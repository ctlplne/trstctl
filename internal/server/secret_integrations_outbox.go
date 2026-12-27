// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync/atomic"
	"time"
	"trstctl.com/trstctl/internal/api"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/cloudauth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pamdiscovery"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secretsync"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// secretIntegrationOutboxDispatcher owns the first-party dynsecret.* and
// secret.sync.* destinations. Keeping this routing explicit prevents the generic
// dispatcher fallback from acknowledging an unknown secret side effect as though
// it had been delivered.
type secretIntegrationOutboxDispatcher struct {
	scheduleLeaseExpiry  func(string, time.Time)
	wakePAMRevocations   func()
	discoveryScan        func(context.Context, orchestrator.Message) error
	discoveryScanFailure func(context.Context, orchestrator.Message) error
	// recordingUpload stores staged gateway recording chunks (A278);
	// recordingUploadFailure keeps one whose attempts ran out.
	recordingUpload        func(context.Context, orchestrator.Message) error
	recordingUploadFailure func(context.Context, orchestrator.Message) error
	dynamicProviders       DynamicSecretProviderRegistry
	// attachProviders binds configuration-built providers to this server
	// (the SSH CA of ssh-certificate providers, A239-L11).
	attachProviders          func([]dynsecret.Provider) []dynsecret.Provider
	awsHoneyAccounts         AWSHoneyAccountRegistry
	recordAWSHoney           func(context.Context, string, projections.AWSHoneyTokenCreated) (store.HoneyToken, error)
	fallbackDynamicProviders []dynsecret.Provider
	syncTargets              SecretSyncTargetRegistry
	fallbackSyncTargets      map[string]*secretsync.Target
	kek                      seal.KeyWrapper
	tenantCrypto             tenantseal.Access
	store                    *store.Store
	log                      *events.Log
	idem                     *orchestrator.Idempotency
	// observeMovedSecretDelivery counts a delivered secret-sync job as its
	// target's consumer read of that version (P6-L4); nil records nothing.
	observeMovedSecretDelivery func(ctx context.Context, tenantID, name string, version int, target string)
	// staticRotation and staticRotationFailure are the API's durable
	// static-provider rotation phase executor and its terminal-failure hook
	// (A14/A15); the server binds them once the API exists.
	staticRotation        func(ctx context.Context, tenantID, commandID string, attempt int) error
	staticRotationFailure func(ctx context.Context, tenantID, commandID string) error

	// Test-only crash seam. Runtime proof uses it to interrupt the worker after a
	// version-creating receiver commits but before the delivered event/outbox ACK.
	// Production leaves it nil.
	afterSecretSyncDelivery func(context.Context, secretSyncOutboxPayload) error
	// Test-only scheduling seam immediately before the command-global receiver
	// authority lock. It lets a terminal append race an older generation that
	// already performed every earlier history check but has not started receiver I/O.
	beforeSecretSyncReceiverAuthority func(context.Context, secretSyncOutboxPayload) error
	// Test-only crash seam after durable failure authority commits but before its
	// deterministic event append. Production leaves it nil.
	afterSecretSyncFailureAuthority func(context.Context, store.SecretSyncReceiverAuthority) error
	// Test-only crash seam after the canonical event append and before projection.
	// It proves recovery reuses retained history after broker dedupe expiry.
	afterCanonicalAppend func(events.Event) error
	// Test-only diagnostic seam. Runtime proof reduces the live provider error to
	// a closed non-secret class in memory; production leaves it nil and durable
	// outbox errors remain the closed AN-8-safe values below.
	afterDynamicSecretDelivery func(error)
}

func secretIntegrationProjector(st *store.Store, log *events.Log, access tenantseal.Access, receiptKey seal.KeyWrapper) *projections.Projector {
	options := []projections.Option{projections.WithCanonicalEventSource(log)}
	if digest := protectedStageDigestFromKey(receiptKey); digest != nil {
		options = append(options, projections.WithProtectedStagedDigest(digest))
	}
	if access != nil {
		options = append(options, projections.WithRewrapPairVerifier(
			func(ctx context.Context, tenantID string, before, after, aad []byte) (bool, error) {
				return tenantseal.VerifyRewrapPair(ctx, access, tenantID, before, after, aad)
			}))
	}
	return projections.New(st, options...)
}

var errSecretSyncReceiverNoDelivery = errors.New("server: secret-sync command completed without receiver delivery")

func queueSecretSyncEvent(ctx context.Context, st *store.Store, log *events.Log, kek seal.KeyWrapper, tenantID, secretName string, secretVersion int, target, remoteKey, idempotencyKey, requestBinding string, value []byte, tenantCrypto tenantseal.Access) error {
	if st == nil || log == nil || kek == nil {
		return errors.New("server: durable secret sync requires store, event log, and KEK")
	}
	if tenantID == "" || secretName == "" || secretVersion <= 0 || target == "" || remoteKey == "" || idempotencyKey == "" || requestBinding == "" {
		return errors.New("server: durable secret sync command is incomplete")
	}
	tenantEpoch, err := st.ApplicationSecretTenantEpoch(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("server: resolve secret-sync tenant lifecycle epoch: %w", err)
	}
	jobID := store.DurableSecretSyncJobIDForEpoch(tenantID, tenantEpoch, idempotencyKey)
	mac, ok := kek.(secretCommandMAC)
	if !ok {
		return errors.New("server: secret-sync value digest key is unavailable")
	}
	valueDigest, err := secretsync.ValueDigest(mac.KeyedDigest, tenantID, jobID, value)
	if err != nil {
		return err
	}
	command := store.SecretSyncJob{
		ID: jobID, TenantID: tenantID, TenantEpoch: tenantEpoch,
		SecretName: secretName, SecretVersion: int64(secretVersion),
		Target: target, RemoteKey: remoteKey, ValueDigest: valueDigest,
		IdempotencyKey: store.SecretSyncOutboxIdempotencyKey(target, jobID), RequestBinding: requestBinding,
	}
	if existing, err := st.GetSecretSyncJob(ctx, tenantID, jobID); err == nil {
		if existing.ValueDigest != command.ValueDigest {
			match, matchErr := secretsync.ValueMatchesDigest(mac.KeyedDigest, tenantID, jobID, value, existing.ValueDigest)
			if matchErr != nil || !match {
				return fmt.Errorf("%w: secret-sync idempotency key already binds another authenticated command", store.ErrIdempotencyConflict)
			}
			command.ValueDigest = existing.ValueDigest
		}
		if !store.SecretSyncCommandMatches(existing, command) {
			return fmt.Errorf("%w: secret-sync idempotency key already binds another authenticated command", store.ErrIdempotencyConflict)
		}
	} else if !store.IsNotFound(err) {
		return err
	}
	eventID := store.SecretSyncQueuedEventID(tenantID, jobID)
	event, found, err := log.EventByID(ctx, eventID)
	if err != nil {
		return err
	}
	if found && command.ValueDigest == valueDigest {
		var retained projections.SecretSyncQueued
		if json.Unmarshal(event.Data, &retained) == nil && retained.ValueDigest != command.ValueDigest {
			match, matchErr := secretsync.ValueMatchesDigest(mac.KeyedDigest, tenantID, jobID, value, retained.ValueDigest)
			if matchErr != nil || !match {
				return fmt.Errorf("%w: secret-sync idempotency key already binds another authenticated command", store.ErrIdempotencyConflict)
			}
			command.ValueDigest = retained.ValueDigest
		}
	}
	if !found && command.ValueDigest != valueDigest {
		return fmt.Errorf("%w: retained secret-sync event is required for this job", store.ErrIdempotencyConflict)
	}
	if !found {
		sealed, sealErr := sealTenantValue(ctx, tenantCrypto, kek, tenantID, value, secretSyncAAD(tenantID, target, jobID, remoteKey))
		if sealErr != nil {
			return sealErr
		}
		payload := projections.SecretSyncQueued{
			TenantEpoch: tenantEpoch, ID: jobID, SecretName: secretName, SecretVersion: int64(secretVersion),
			Target: target, RemoteKey: remoteKey, ValueDigest: command.ValueDigest,
			IdempotencyKey: command.IdempotencyKey, RequestBinding: requestBinding, Sealed: sealed,
			ReadFirst: secretsync.ReadsBeforeWrite(ctx),
		}
		data, marshalErr := json.Marshal(payload)
		if marshalErr != nil {
			return marshalErr
		}
		event, err = log.Append(ctx, events.Event{
			ID: eventID, Type: projections.EventSecretSyncQueued, TenantID: tenantID,
			SchemaVersion: projections.SecretSyncEventSchemaVersion, Data: data,
		})
		if err != nil {
			return err
		}
	}
	if err := validateCanonicalSecretSyncQueued(ctx, event, command, value, kek, tenantCrypto); err != nil {
		return err
	}
	if err := secretIntegrationProjector(st, log, tenantCrypto, kek).Apply(ctx, event); err != nil {
		return err
	}
	stored, err := st.GetSecretSyncJob(ctx, tenantID, jobID)
	if err != nil {
		return err
	}
	if !store.SecretSyncCommandMatches(stored, command) {
		return fmt.Errorf("%w: secret-sync idempotency key already binds another authenticated command", store.ErrIdempotencyConflict)
	}
	return nil
}

// validateCanonicalSecretSyncQueued treats retained event history as the permanent
// idempotency fence. Sealing is randomized, so a retry cannot compare freshly
// marshaled event bytes after JetStream's finite duplicate window. It instead
// validates every stable command field, the authenticated actor, and the opened
// plaintext in constant time before reusing the canonical ciphertext/event.
func validateCanonicalSecretSyncQueued(ctx context.Context, event events.Event, command store.SecretSyncJob, value []byte, kek seal.KeyWrapper, tenantCrypto tenantseal.Access) error {
	var expectedActor *events.Actor
	if actor, ok := events.ActorFromContext(ctx); ok {
		expectedActor = &actor
	}
	if event.ID != store.SecretSyncQueuedEventID(command.TenantID, command.ID) ||
		event.Type != projections.EventSecretSyncQueued || event.TenantID != command.TenantID ||
		event.SchemaVersion != projections.SecretSyncEventSchemaVersion || event.Time.IsZero() ||
		!reflect.DeepEqual(event.Actor, expectedActor) {
		return fmt.Errorf("%w: canonical secret-sync queued event envelope differs", store.ErrIdempotencyConflict)
	}
	var payload projections.SecretSyncQueued
	if err := json.Unmarshal(event.Data, &payload); err != nil {
		return fmt.Errorf("%w: canonical secret-sync queued payload is invalid", store.ErrIdempotencyConflict)
	}
	if payload.TenantEpoch != command.TenantEpoch || payload.ID != command.ID || payload.SecretName != command.SecretName ||
		payload.SecretVersion != command.SecretVersion || payload.Target != command.Target ||
		payload.RemoteKey != command.RemoteKey || payload.ValueDigest != command.ValueDigest ||
		payload.IdempotencyKey != command.IdempotencyKey || payload.RequestBinding != command.RequestBinding || len(payload.Sealed) == 0 {
		return fmt.Errorf("%w: canonical secret-sync queued command differs", store.ErrIdempotencyConflict)
	}
	opened, err := openTenantValue(ctx, tenantCrypto, kek, command.TenantID, payload.Sealed,
		secretSyncAAD(command.TenantID, command.Target, command.ID, command.RemoteKey))
	if err != nil {
		return fmt.Errorf("%w: canonical secret-sync queued value cannot be opened", store.ErrIdempotencyConflict)
	}
	defer secret.Wipe(opened)
	if !crypto.ConstantTimeEqual(opened, value) {
		return fmt.Errorf("%w: canonical secret-sync queued value differs", store.ErrIdempotencyConflict)
	}
	return nil
}

// Deliver returns handled=false only for a destination outside this subsystem.
// A recognized but unconfigured/invalid destination is handled with an error so
// the outbox retains it for operator-visible retry instead of marking it done.
func (d *secretIntegrationOutboxDispatcher) Deliver(ctx context.Context, m orchestrator.Message) (handled bool, err error) {
	switch {
	case m.Destination == pamdiscovery.ScanDestination:
		if d.discoveryScan == nil {
			return true, errors.New("server: PAM discovery worker unavailable")
		}
		return true, d.discoveryScan(ctx, m)
	case m.Destination == pamRecordingStoreDestination:
		if d.recordingUpload == nil {
			return true, errors.New("server: PAM recording upload worker unavailable")
		}
		return true, d.recordingUpload(ctx, m)
	case m.Destination == dynamicSecretIssueDestination:
		err := judgeProvider(ctx, m, d.issueDynamicSecret)
		if d.afterDynamicSecretDelivery != nil {
			d.afterDynamicSecretDelivery(err)
		}
		return true, err
	case m.Destination == store.PostgresRenewalDestination:
		return true, judgeProvider(ctx, m, func(ctx context.Context, m orchestrator.Message) error { return d.renewPostgresLease(ctx, m, false) })
	case m.Destination == dynamicSecretCleanupDestination:
		return true, judgeProvider(ctx, m, d.cleanupDynamicSecretLeftover)
	case m.Destination == dynamicSecretRevokeDestination:
		return true, judgeProvider(ctx, m, d.revokeDynamicSecret)
	case m.Destination == store.SecretStaticRotationDestination:
		if d.staticRotation == nil {
			return true, errors.New("server: static rotation worker is not configured")
		}
		command, err := d.bindStaticRotationOutbox(ctx, m)
		if err != nil {
			return true, err
		}
		return true, judgeProvider(ctx, m, func(ctx context.Context, m orchestrator.Message) error {
			return d.staticRotation(ctx, m.TenantID, command.ID, m.Attempts)
		})
	case m.Destination == store.AWSHoneyScanDestination:
		return true, d.scanAWSHoneyToken(ctx, m)
	case m.Destination == store.SecretScopedSyncDeleteDestination:
		return true, d.deleteScopedSyncKey(ctx, m)
	case strings.HasPrefix(m.Destination, secretSyncDestinationPrefix):
		return true, d.deliverSecretSync(ctx, m)
	case strings.HasPrefix(m.Destination, "dynsecret.") || strings.HasPrefix(m.Destination, "secret.sync"):
		return true, fmt.Errorf("server: unsupported first-party secret integration outbox destination %q", m.Destination)
	default:
		return false, nil
	}
}

// judgeProvider runs one delivery to a secret provider. The provider's lane has
// one circuit for all its roles, so a failure that the provider answered belongs
// to its own command: a role that cannot be issued or revoked must not hold
// back the leases of another. No connection, a server error or a refused
// credential concern the provider and still count.
func judgeProvider(ctx context.Context, m orchestrator.Message, deliver func(context.Context, orchestrator.Message) error) error {
	ctx, health := watchReceiver(ctx)
	return health.judge(deliver(ctx, m))
}

func (d *secretIntegrationOutboxDispatcher) dynamicProvidersForTenant(tenantID string) []dynsecret.Provider {
	providers := append([]dynsecret.Provider(nil), d.fallbackDynamicProviders...)
	if d.dynamicProviders != nil {
		providers = d.dynamicProviders.ForTenant(tenantID)
	}
	if d.attachProviders != nil {
		providers = d.attachProviders(providers)
	}
	return providers
}

// DeliverTerminalFailure projects the terminal state for a secret integration
// before the generic outbox marks its row failed. It deliberately records a
// closed-set message rather than cause.Error(): an upstream may echo a credential
// in its response body, and neither the event log nor PostgreSQL may retain that
// text (AN-8).
func (d *secretIntegrationOutboxDispatcher) DeliverTerminalFailure(ctx context.Context, m orchestrator.Message, cause error) (handled bool, err error) {
	if m.Destination == pamdiscovery.ScanDestination {
		if d.discoveryScanFailure == nil {
			return true, errors.New("server: PAM discovery failure worker unavailable")
		}
		return true, d.discoveryScanFailure(ctx, m)
	}
	if m.Destination == pamRecordingStoreDestination {
		if d.recordingUploadFailure == nil {
			return true, errors.New("server: PAM recording upload failure worker unavailable")
		}
		return true, d.recordingUploadFailure(ctx, m)
	}
	const terminal = "external delivery exhausted its retry budget"
	switch {
	case m.Destination == store.PostgresRenewalDestination:
		return true, d.renewPostgresLease(ctx, m, true)
	case m.Destination == store.SecretScopedSyncDeleteDestination:
		return true, d.failScopedSyncDelete(ctx, m, terminal)
	case m.Destination == store.SecretStaticRotationDestination:
		if d.staticRotationFailure == nil {
			return true, errors.New("server: static rotation worker is not configured")
		}
		command, err := d.bindStaticRotationOutbox(ctx, m)
		if err != nil {
			return true, err
		}
		return true, d.staticRotationFailure(ctx, m.TenantID, command.ID)
	case m.Destination == dynamicSecretIssueDestination:
		var command projections.DynamicSecretIssueCommand
		if err := json.Unmarshal(m.Payload, &command); err != nil || command.TenantEpoch == "" || command.ID == "" {
			return true, errors.New("server: terminal dynamic-secret issuance payload is invalid")
		}
		if d.store == nil {
			return true, errors.New("server: terminal dynamic-secret issuance requires tenant epoch authority")
		}
		record, err := d.store.GetDynamicSecretLease(ctx, m.TenantID, command.ID)
		if err != nil {
			return true, err
		}
		if m.IdempotencyKey != store.DynamicSecretIssueOutboxIdempotencyKey(command.TenantEpoch, command.ID) ||
			record.TenantEpoch != command.TenantEpoch || record.IssueOutboxID != m.ID ||
			record.IdempotencyKey != command.IdempotencyKey || record.RequestBinding != command.RequestBinding ||
			record.Provider != command.Provider || record.Role != command.Role ||
			!dynamicSecretPersistedTimeEqual(record.ExpiresAt, command.ExpiresAt) ||
			!dynamicSecretPersistedTimeEqual(record.HardExpiresAt, command.HardExpiresAt) {
			return true, errors.New("server: terminal dynamic-secret issuance does not match its projected command")
		}
		// An activated decoy already has a provider key. If local recording
		// failed at the attempt limit, keep the processing lease recoverable
		// until inventory and monitoring are durable. Never refund an attempt
		// that may already have reached IAM.
		if record.State == store.DynamicSecretLeaseActive && strings.HasPrefix(command.Provider, awsHoneyProviderPrefix) {
			placement, err := d.verifyCanonicalDynamicSecretIssue(ctx, m, command)
			if err != nil {
				return true, err
			}
			if placement != nil {
				if err := d.finishAWSHoney(ctx, m.TenantID, command, placement, record.BackendRef); err != nil {
					return true, err
				}
				// A terminal callback can only mark the row failed. Let the
				// next delivery observe the active lease and finalize normally.
				return true, errors.New("server: AWS decoy inventory recovered, pending delivery confirmation")
			}
		}
		if record.State != store.DynamicSecretLeasePending {
			return true, nil
		}
		// A provider may have succeeded and appended its immutable issued event
		// while SQL projection or outbox finalization failed. Recover that
		// canonical result before considering retry exhaustion terminal. Defer
		// this claim once so the next delivery sees the active lease and can
		// finalize the outbox as delivered, without a second provider call.
		issuedEventID := dynamicSecretEventID(m.TenantID, command.TenantEpoch, "provider-issued", command.ID)
		if recovered, recoverErr := d.recoverDynamicSecretIssued(ctx, issuedEventID, m.TenantID, command); recoverErr != nil {
			return true, recoverErr
		} else if recovered {
			return true, orchestrator.DeferDelivery(errors.New("canonical dynamic-secret issuance recovered; finalize on next delivery"))
		}
		if err := d.queueLeftoverCleanup(ctx, m.TenantID, record, cause); err != nil {
			return true, err
		}
		failure := d.dynamicSecretTerminalIssueFailure(m.TenantID, command.Provider, cause)
		return true, d.appendAndProjectID(ctx, dynamicSecretEventID(m.TenantID, command.TenantEpoch, "provider-issue-failed", command.ID), m.TenantID, projections.EventDynamicSecretLeaseIssuanceFailed,
			projections.DynamicSecretLeaseIssuanceFailure{TenantEpoch: record.TenantEpoch, ID: command.ID, Error: failure})
	case m.Destination == dynamicSecretRevokeDestination:
		item, record, err := d.bindDynamicSecretRevokeOutbox(ctx, m)
		if err != nil {
			return true, err
		}
		if settled, _, err := d.recoverDynamicSecretRevocationOutcome(ctx, m, item, record); err != nil || settled {
			d.notifyPAMRevocation(record, err)
			return true, err
		}
		outcomeID := item.LeaseID
		if item.AttemptID != "" {
			outcomeID = item.AttemptID
		}
		err = d.appendAndProjectID(ctx, dynamicSecretEventID(m.TenantID, item.TenantEpoch, "provider-revocation-failed", outcomeID), m.TenantID, projections.EventDynamicSecretLeaseRevocationFailed,
			projections.DynamicSecretLeaseFailure{TenantEpoch: item.TenantEpoch, ID: item.LeaseID, AttemptID: item.AttemptID, Error: terminal})
		d.notifyPAMRevocation(record, err)
		return true, err
	case strings.HasPrefix(m.Destination, secretSyncDestinationPrefix):
		var payload secretSyncOutboxPayload
		if err := json.Unmarshal(m.Payload, &payload); err != nil || payload.ID == "" || payload.Key == "" || payload.Target == "" || len(payload.Sealed) == 0 {
			return true, errors.New("server: terminal secret-sync payload is invalid")
		}
		if d.store == nil || d.log == nil {
			return true, errors.New("server: terminal secret-sync failure requires store and retained event history")
		}
		record, err := d.store.GetSecretSyncJob(ctx, m.TenantID, payload.ID)
		if err != nil {
			return true, err
		}
		targetID := strings.TrimPrefix(m.Destination, secretSyncDestinationPrefix)
		if record.OutboxID != m.ID || record.IdempotencyKey != m.IdempotencyKey || record.Target != targetID || record.RemoteKey != payload.Key || record.RequestBinding != payload.RequestBinding || payload.Target != targetID {
			return true, errors.New("server: terminal secret-sync failure does not match its projected command")
		}
		if cause == nil {
			return true, errors.New("server: terminal secret-sync failure has no delivery cause")
		}
		if !orchestrator.IsDefiniteNoEffect(cause) {
			// The retry budget is spent on an ambiguous receiver. Read the receiver
			// back where the target can: a match delivers, a provable absence
			// fails with reconciled authority, and only an unreadable receiver
			// stays pending for the operator's reconcile command.
			out, reconcileErr := d.ReconcileSecretSyncJob(ctx, m.TenantID, payload.ID, false, "", "")
			if reconcileErr != nil {
				return true, reconcileErr
			}
			switch out.Outcome {
			case api.SecretSyncReconcileDelivered, api.SecretSyncReconcileFailed, api.SecretSyncReconcileSettled, api.SecretSyncReconcileTerminal:
				return true, nil
			}
			return true, orchestrator.DeferDelivery(cause)
		}
		switch record.Status {
		case store.SecretSyncJobFailed:
			return true, nil
		case store.SecretSyncJobDelivered:
			// The generic finalizer still sees the current delivery error. Refund this
			// stale claim so a cleanup claim can observe delivered and ACK it.
			return true, orchestrator.DeferDelivery(cause)
		case store.SecretSyncJobPending:
		default:
			return true, fmt.Errorf("server: terminal secret-sync job has invalid projected status %q", record.Status)
		}
		if record.TargetOrder <= 0 {
			return true, errors.New("server: migration-derived secret-sync command cannot be terminalized by a new worker")
		}
		if err := validateProjectedSecretSyncSourceWithCustody(ctx, d.store, d.log, d.tenantCrypto, record, payload); err != nil {
			return true, err
		}
		if m.Attempts < 1 {
			return true, errors.New("server: terminal secret-sync failure requires a positive attempt count")
		}
		return true, d.terminalizeSecretSyncFailure(ctx, m, record, cause, terminal, 0, true)
	default:
		return false, nil
	}
}

func (d *secretIntegrationOutboxDispatcher) bindStaticRotationOutbox(ctx context.Context, m orchestrator.Message) (store.SecretStaticRotationCommand, error) {
	var command store.SecretStaticRotationCommand
	var wire store.SecretStaticRotationDispatch
	if d.store == nil || json.Unmarshal(m.Payload, &wire) != nil || wire.ID == "" || wire.TenantEpoch == "" {
		return command, errors.New("server: static rotation dispatch lacks its command identity")
	}
	legacy := wire.DispatchVersion == 0
	if !legacy {
		canonical, err := json.Marshal(wire)
		if err != nil || wire.DispatchVersion != 2 || !bytes.Equal(canonical, m.Payload) {
			return command, errors.New("server: static rotation dispatch shape is invalid")
		}
	}
	command, err := d.store.GetSecretStaticRotationCommand(ctx, m.TenantID, wire.ID)
	if err != nil {
		return command, err
	}
	if command.TenantEpoch != wire.TenantEpoch || command.OutboxID != m.ID ||
		m.Destination != store.SecretStaticRotationDestination ||
		m.IdempotencyKey != command.OutboxKey() ||
		(m.EffectLane != "" && m.EffectLane != "dynsecret.provider:"+command.Provider) {
		return command, errors.New("server: static rotation dispatch does not match its projected command")
	}
	if legacy {
		var old projections.SecretStaticRotationQueued
		if json.Unmarshal(m.Payload, &old) != nil || old.Provider != command.Provider || old.Key != command.Key ||
			old.OldRef != command.OldRef || old.RequestBinding != command.RequestBinding ||
			old.ExpectedVersion != command.ExpectedVersion || old.IdempotencyKeyDigest != command.IdempotencyKeyDigest {
			return command, errors.New("server: legacy static rotation dispatch differs from its source")
		}
	}
	return command, d.store.ValidateStaticRotationOutboxClaim(ctx, command, m.Payload, legacy)
}

// awsSTSIndeterminateIssue is the terminal text of an AWS STS issuance whose
// outcome is unknown.
const awsSTSIndeterminateIssue = "AWS STS AssumeRole outcome is indeterminate; an external session may exist. Reconcile this lease in CloudTrail before issuing another credential"

func (d *secretIntegrationOutboxDispatcher) dynamicSecretTerminalIssueFailure(tenantID, providerID string, cause error) string {
	const exhausted = "external delivery exhausted its retry budget"
	// A target that stopped the attempt with a closed cause keeps that cause,
	// so the person who asked sees where it stopped.
	var classified interface{ SafeDeliveryClass() string }
	if errors.As(cause, &classified) && store.StaticRotationCauseOfClass(classified.SafeDeliveryClass()) != "" {
		return classified.SafeDeliveryClass()
	}
	if !errors.Is(cause, orchestrator.ErrEffectIndeterminate) {
		return exhausted
	}
	for _, provider := range d.dynamicProvidersForTenant(tenantID) {
		guarded, ok := provider.(interface{ DynamicSecretNeedsAtMostOnceEffect() bool })
		if provider.Name() != providerID || !ok || !guarded.DynamicSecretNeedsAtMostOnceEffect() {
			continue
		}
		// A provider that states what may exist upstream says it; AWS STS, the
		// first at-most-once provider, keeps its CloudTrail reconciliation text.
		if stated, ok := provider.(interface{ DynamicSecretIndeterminateIssue() string }); ok {
			return stated.DynamicSecretIndeterminateIssue()
		}
		return awsSTSIndeterminateIssue
	}
	return exhausted
}

// issueDynamicSecret is the only production path allowed to call Provider.Generate.
// The request handler projects this command first, and worker retries always reuse
// the deterministic lease id as the provider idempotency identity.
func (d *secretIntegrationOutboxDispatcher) issueDynamicSecret(ctx context.Context, m orchestrator.Message) error {
	if d.kek == nil || d.store == nil || d.log == nil {
		return errors.New("server: dynamic-secret issuance requires KEK, store, and event log")
	}
	var command projections.DynamicSecretIssueCommand
	if err := json.Unmarshal(m.Payload, &command); err != nil {
		return fmt.Errorf("server: decode dynamic-secret issuance: %w", err)
	}
	if command.TenantEpoch == "" || command.ID == "" || command.IdempotencyKey == "" || command.Provider == "" || command.Role == "" || command.ExpiresAt.IsZero() || command.HardExpiresAt.IsZero() {
		return errors.New("server: dynamic-secret issuance payload is incomplete")
	}
	if m.IdempotencyKey != store.DynamicSecretIssueOutboxIdempotencyKey(command.TenantEpoch, command.ID) {
		return errors.New("server: dynamic-secret issuance outbox identity is mismatched")
	}
	record, err := d.store.GetDynamicSecretLease(ctx, m.TenantID, command.ID)
	if err != nil {
		return err
	}
	if record.TenantEpoch != command.TenantEpoch || record.IdempotencyKey != command.IdempotencyKey ||
		record.RequestBinding != command.RequestBinding || record.Provider != command.Provider ||
		record.Role != command.Role ||
		!dynamicSecretPersistedTimeEqual(record.HardExpiresAt, command.HardExpiresAt) {
		return errors.New("server: dynamic-secret issuance command does not match its lease")
	}
	// The issue outbox retains the original requested expiry. Renewal and
	// revocation legitimately change the lease's current expiry after issuance;
	// comparing that mutable field on a terminal lease traps its old issue row
	// ahead of every newer command in the provider's FIFO lane. Pending leases
	// still need the exact original deadline before any provider call.
	if record.State == store.DynamicSecretLeasePending &&
		!dynamicSecretPersistedTimeEqual(record.ExpiresAt, command.ExpiresAt) {
		return errors.New("server: dynamic-secret issuance command does not match its pending lease")
	}
	var placement *awsHoneyPlacement
	if record.State != store.DynamicSecretLeasePending || strings.HasPrefix(command.Provider, awsHoneyProviderPrefix) {
		placement, err = d.verifyCanonicalDynamicSecretIssue(ctx, m, command)
		if err != nil {
			return err
		}
	}
	if m.ID != 0 && record.IssueOutboxID != m.ID {
		return errors.New("server: dynamic-secret issuance outbox does not own its lease")
	}
	switch record.State {
	case store.DynamicSecretLeaseActive:
		if record.BackendRef == "" || len(record.SealedCredential) == 0 {
			return errors.New("server: active dynamic-secret lease has no sealed result")
		}
		d.noteLeaseExpiry(m.TenantID, record.ExpiresAt)
		return d.finishAWSHoney(ctx, m.TenantID, command, placement, record.BackendRef) // never create a second key.
	case store.DynamicSecretLeaseFailed, store.DynamicSecretLeaseRevoked:
		return nil
	case store.DynamicSecretLeasePending:
	default:
		return fmt.Errorf("server: unsupported dynamic-secret lease state %q", record.State)
	}
	issuedEventID := dynamicSecretEventID(m.TenantID, command.TenantEpoch, "provider-issued", command.ID)
	if recovered, recoverErr := d.recoverDynamicSecretIssued(ctx, issuedEventID, m.TenantID, command); recoverErr != nil {
		return recoverErr
	} else if recovered {
		d.noteLeaseExpiry(m.TenantID, record.ExpiresAt)
		if placement == nil {
			return nil
		}
		active, readErr := d.store.GetDynamicSecretLease(ctx, m.TenantID, command.ID)
		if readErr != nil {
			return readErr
		}
		return d.finishAWSHoney(ctx, m.TenantID, command, placement, active.BackendRef)
	}
	// The requested deadline controls whether a new credential may still
	// be minted, even for providers that use a longer native lifetime. A
	// retry after that deadline must close the pending lease without contacting
	// the provider or appending an issued event whose issue time is too late.
	if !time.Now().Before(record.ExpiresAt) {
		return d.appendAndProjectID(ctx, dynamicSecretEventID(m.TenantID, command.TenantEpoch, "provider-issue-failed", command.ID), m.TenantID, projections.EventDynamicSecretLeaseIssuanceFailed, projections.DynamicSecretLeaseIssuanceFailure{
			TenantEpoch: record.TenantEpoch, ID: record.ID,
			Error: "requested lease expired before provider credential creation",
		})
	}
	nativeTTL := time.Until(record.HardExpiresAt)
	if nativeTTL <= 0 {
		return d.appendAndProjectID(ctx, dynamicSecretEventID(m.TenantID, command.TenantEpoch, "provider-issue-failed", command.ID), m.TenantID, projections.EventDynamicSecretLeaseIssuanceFailed, projections.DynamicSecretLeaseIssuanceFailure{
			TenantEpoch: record.TenantEpoch, ID: record.ID,
			Error: "provider credential validity window elapsed before issuance",
		})
	}
	var provider dynsecret.Provider
	for _, candidate := range d.dynamicProvidersForTenant(m.TenantID) {
		if candidate.Name() == command.Provider {
			provider = candidate
			break
		}
	}
	if provider == nil {
		return fmt.Errorf("server: dynamic-secret provider %q is not configured for tenant", command.Provider)
	}
	if placement != nil {
		aws, ok := provider.(*awsHoneyProvider)
		if !ok || aws.cfg.TenantID != m.TenantID || aws.cfg.AccountID != placement.plan.AccountID || !reflect.DeepEqual(aws.cfg.Regions, placement.plan.Regions) || int(aws.interval/time.Second) != placement.plan.PollIntervalSeconds {
			return errors.New("server: AWS decoy account or monitoring scope changed before issuance")
		}
	}
	// Kubernetes TokenRequest tokens, AWS STS sessions and OAuth access tokens
	// are immutable. Rotating renewal issues a replacement lease (an access token
	// is not extended at all), so native validity matches the requested lease
	// duration rather than the longer renewal ceiling.
	providerType := ""
	if typed, ok := provider.(interface{ DynamicSecretProviderType() string }); ok {
		providerType = typed.DynamicSecretProviderType()
	}
	switch providerType {
	case "kubernetes", "aws-iam", "aws-sts", "oauth-client-credentials", "github-app":
		nativeTTL = record.ExpiresAt.Sub(record.IssuedAt)
	}
	// A credential that expires in its backend with the lease (A239-L2: an
	// ldap provider with dynamic_entries) is kept there until the lease's own
	// expiry, not the renewal ceiling; each renewal moves it
	// (refreshNativeExpiry), so the backend ends it with the lease even when
	// trstctl does not.
	if expiring, ok := provider.(interface{ DynamicSecretBackendExpiry() string }); ok && expiring.DynamicSecretBackendExpiry() != "" {
		nativeTTL = time.Until(record.ExpiresAt)
	}
	if (providerType == "aws-iam" || providerType == "aws-sts") && nativeTTL+time.Second <= 15*time.Minute {
		return d.appendAndProjectID(ctx, dynamicSecretEventID(m.TenantID, command.TenantEpoch, "provider-issue-failed", command.ID), m.TenantID, projections.EventDynamicSecretLeaseIssuanceFailed, projections.DynamicSecretLeaseIssuanceFailure{
			TenantEpoch: record.TenantEpoch, ID: record.ID,
			Error: "AWS STS minimum 15-minute native validity window elapsed before issuance",
		})
	}
	// The registration epoch binds the lease's principal name to this
	// registration of the tenant (CR-220).
	request := dynsecret.GenerateRequest{Role: command.Role, TTL: nativeTTL, LeaseID: command.ID, TenantEpoch: command.TenantEpoch}
	if providerType == "postgresql" && command.Role != dynsecret.DecoyRole {
		request.LeaseExpiresAt = record.ExpiresAt.UTC()
		request.TTL = time.Until(request.LeaseExpiresAt)
	}
	credential, err := d.generateDynamicSecretCredential(ctx, m, command, record, provider, request)
	if err != nil {
		return refusedByTarget(ctx, d.store, m, "issuing credentials from "+command.Provider+" for the role "+command.Role, err)
	}
	if credential.BackendRef == "" || len(credential.Secret) == 0 {
		secret.Wipe(credential.Secret)
		return errors.New("server: dynamic-secret provider returned an incomplete credential")
	}
	locked, err := secret.NewFrom(credential.Secret)
	secret.Wipe(credential.Secret)
	credential.Secret = nil
	if err != nil {
		return fmt.Errorf("server: lock generated dynamic-secret credential: %w", err)
	}
	defer locked.Destroy()
	if err := dynsecret.ValidateIssuedHostedReference(provider, command.Role, credential.BackendRef, locked.Bytes()); err != nil {
		return err
	}
	sealedCredential, err := sealTenantValue(ctx, d.tenantCrypto, d.kek, m.TenantID, locked.Bytes(), dynamicSecretCredentialAAD(m.TenantID, command.ID, command.Provider))
	if err != nil {
		return fmt.Errorf("server: seal dynamic-secret credential result: %w", err)
	}
	issued := projections.DynamicSecretLeaseIssued{
		TenantEpoch: command.TenantEpoch, ID: command.ID, IdempotencyKey: command.IdempotencyKey,
		RequestBinding: command.RequestBinding, Provider: command.Provider,
		Role: command.Role, BackendRef: credential.BackendRef, SealedCredential: sealedCredential,
		ExpiresAt: command.ExpiresAt, HardExpiresAt: command.HardExpiresAt,
	}
	var payload any = issued
	if kind := dynsecret.HostedReferenceProviderType(provider); kind != "" {
		payload = projections.DynamicSecretLeaseIssuedV3{DynamicSecretLeaseIssued: issued, HostedProviderType: kind}
	}
	if err := d.appendAndProjectID(ctx, issuedEventID, m.TenantID, projections.EventDynamicSecretLeaseIssued, payload); err != nil {
		return err
	}
	d.noteLeaseExpiry(m.TenantID, issued.ExpiresAt)
	return d.finishAWSHoney(ctx, m.TenantID, command, placement, issued.BackendRef)
}

func (d *secretIntegrationOutboxDispatcher) noteLeaseExpiry(tenant string, at time.Time) {
	if d.scheduleLeaseExpiry != nil {
		d.scheduleLeaseExpiry(tenant, at)
	}
}

type awsHoneyPlacement struct {
	plan  projections.AWSHoneyPlan
	actor *events.Actor
}

// verifyCanonicalDynamicSecretIssue binds the outbox to its original expiry
// and, for IAM decoys, the placement and actor approved before the first call.
func (d *secretIntegrationOutboxDispatcher) verifyCanonicalDynamicSecretIssue(
	ctx context.Context, m orchestrator.Message, command projections.DynamicSecretIssueCommand,
) (*awsHoneyPlacement, error) {
	// The current expiry is no longer the issue command's expiry. Verify the
	// latter against the immutable event before settling an old outbox row.
	canonical, found, err := d.log.EventByID(ctx,
		dynamicSecretEventID(m.TenantID, command.TenantEpoch, "issue-requested", command.ID))
	if err != nil {
		return nil, fmt.Errorf("server: read canonical dynamic-secret issue command: %w", err)
	}
	if !found || canonical.Type != projections.EventDynamicSecretLeasePending || canonical.TenantID != m.TenantID {
		return nil, errors.New("server: canonical dynamic-secret issue command is missing")
	}
	var original projections.DynamicSecretLeasePending
	if err := json.Unmarshal(canonical.Data, &original); err != nil {
		return nil, errors.New("server: canonical dynamic-secret issue command is invalid")
	}
	if original.TenantEpoch != command.TenantEpoch || original.ID != command.ID ||
		original.IdempotencyKey != command.IdempotencyKey || original.RequestBinding != command.RequestBinding ||
		original.Provider != command.Provider || original.Role != command.Role ||
		!dynamicSecretPersistedTimeEqual(original.ExpiresAt, command.ExpiresAt) ||
		!dynamicSecretPersistedTimeEqual(original.HardExpiresAt, command.HardExpiresAt) {
		return nil, errors.New("server: dynamic-secret issue outbox differs from its canonical event")
	}
	if err := original.ValidateAWSHoneyPlan(canonical.SchemaVersion); err != nil {
		return nil, err
	}
	if original.AWSHoney == nil {
		return nil, nil
	}
	if d.recordAWSHoney == nil {
		return nil, errors.New("server: AWS decoy inventory recording unavailable")
	}
	return &awsHoneyPlacement{plan: *original.AWSHoney, actor: canonical.Actor}, nil
}

// finishAWSHoney makes recording the credential and scheduling the first scan
// part of outbox delivery. An interrupted HTTP request can no longer skip it.
// Replay uses the original authenticated actor and deterministic lease event.
func (d *secretIntegrationOutboxDispatcher) finishAWSHoney(ctx context.Context, tenantID string, cmd projections.DynamicSecretIssueCommand, placement *awsHoneyPlacement, ref string) error {
	if placement == nil {
		return nil
	}
	account, lease, key, _, ok := dynsecret.AWSHoneyReference(ref)
	if !ok || account != placement.plan.AccountID || lease != cmd.ID {
		return errors.New("server: IAM result does not match the accepted decoy placement")
	}
	ctx = events.ContextWithoutActor(ctx)
	if placement.actor != nil {
		ctx = events.ContextWithActor(ctx, *placement.actor)
	}
	_, err := d.recordAWSHoney(ctx, tenantID, placement.plan.Created(lease, key))
	return err
}

// generateDynamicSecretCredential owns the provider preparation state machine.
// Immutable preparation evidence is recovered or projected before the external
// provider call, and plaintext retry identity stays in locked memory only while
// GeneratePrepared is executing.
func (d *secretIntegrationOutboxDispatcher) generateDynamicSecretCredential(
	ctx context.Context,
	m orchestrator.Message,
	command projections.DynamicSecretIssueCommand,
	record store.DynamicSecretLease,
	provider dynsecret.Provider,
	request dynsecret.GenerateRequest,
) (dynsecret.Credential, error) {
	preparedProvider, preparedCapable := provider.(dynsecret.PreparedProvider)
	if !preparedCapable {
		if len(command.SealedPreparation) > 0 || len(record.SealedPreparation) > 0 {
			return dynsecret.Credential{}, errors.New("server: dynamic-secret command carries preparation for an incompatible provider")
		}
		if guarded, ok := provider.(interface{ DynamicSecretNeedsAtMostOnceEffect() bool }); ok && guarded.DynamicSecretNeedsAtMostOnceEffect() {
			if d.idem == nil {
				return dynsecret.Credential{}, errors.New("server: at-most-once dynamic-secret issuance requires durable effect protection")
			}
			// The effect key names the lease; AWS keeps its original prefix so
			// effects recorded before OAuth providers existed still match.
			key := "dynsecret-sts:" + command.ID
			if typed, ok := provider.(interface{ DynamicSecretProviderType() string }); ok {
				switch typed.DynamicSecretProviderType() {
				case "oauth-client-credentials":
					key = "dynsecret-oauth:" + command.ID
				case "tailscale":
					key = "dynsecret-tailscale:" + command.ID
				}
			}
			var refusal error
			result, err := d.idem.DoAtMostOnceEffect(ctx, m.TenantID, key, func(callCtx context.Context) ([]byte, error) {
				traced, sent := netsec.TraceSend(callCtx)
				credential, generateErr := provider.Generate(traced, request)
				if sent.BeforeSend(generateErr) {
					// The provider never got the request, so it minted nothing and
					// the lease's next attempt may ask again.
					return nil, orchestrator.ConfirmedNoMutation(generateErr)
				}
				if key == "dynsecret-sts:"+command.ID && turnedDown(generateErr) {
					// STS turned the request down, so it minted nothing: a right
					// that is granted later lets the next attempt ask again.
					refusal = generateErr
					return nil, orchestrator.ConfirmedNoMutation(generateErr)
				}
				if generateErr != nil {
					return nil, generateErr
				}
				defer func() { secret.Wipe(credential.Secret) }()
				return json.Marshal(credential) // #nosec G117 -- the result is sealed by DoAtMostOnceEffect and plaintext is wiped after issue (CWE-200)
			})
			if err != nil {
				// The released claim keeps only a closed class; the provider's
				// reason is for the person who waits for the lease.
				return dynsecret.Credential{}, fmt.Errorf("server: at-most-once dynamic-secret lease %s: %w", command.ID, errors.Join(err, refusal))
			}
			defer secret.Wipe(result)
			var credential dynsecret.Credential
			if err := json.Unmarshal(result, &credential); err != nil {
				return dynsecret.Credential{}, fmt.Errorf("server: decode protected AWS STS lease result: %w", err)
			}
			return credential, nil
		}
		credential, err := provider.Generate(ctx, request)
		if err != nil {
			return dynsecret.Credential{}, fmt.Errorf("server: generate dynamic-secret lease %s with provider %s: %w", command.ID, command.Provider, dynamicIssueDeliveryError(err))
		}
		return credential, nil
	}
	preparedEventID := dynamicSecretEventID(m.TenantID, command.TenantEpoch, "provider-prepared", command.ID)
	// Read immutable preparation evidence before either Prepare or
	// GeneratePrepared can touch the provider. SQL can lag the event log after a
	// crash, including when an older row still carries preparation ciphertext.
	recoveredPreparation, err := d.recoverDynamicSecretPrepared(ctx, preparedEventID, m.TenantID, command)
	if err != nil {
		return dynsecret.Credential{}, err
	}
	sealedPreparation := record.SealedPreparation
	if len(sealedPreparation) > 0 && len(command.SealedPreparation) > 0 &&
		!bytes.Equal(sealedPreparation, command.SealedPreparation) {
		return dynsecret.Credential{}, fmt.Errorf("%w: projected and queued dynamic-secret preparations differ", store.ErrIdempotencyConflict)
	}
	if len(sealedPreparation) == 0 {
		// Compatibility with pending intents written before preparation moved
		// wholly into the worker.
		sealedPreparation = command.SealedPreparation
	}
	if recoveredPreparation {
		record, err = d.store.GetDynamicSecretLease(ctx, m.TenantID, command.ID)
		if err != nil {
			return dynsecret.Credential{}, fmt.Errorf("server: reload recovered dynamic-secret preparation: %w", err)
		}
		if record.TenantEpoch != command.TenantEpoch || record.State != store.DynamicSecretLeasePending ||
			len(record.SealedPreparation) == 0 {
			return dynsecret.Credential{}, errors.New("server: recovered dynamic-secret preparation lost its pending command binding")
		}
		if len(sealedPreparation) > 0 && !bytes.Equal(sealedPreparation, record.SealedPreparation) {
			return dynsecret.Credential{}, fmt.Errorf("%w: retained and projected dynamic-secret preparations differ", store.ErrIdempotencyConflict)
		}
		sealedPreparation = record.SealedPreparation
	}
	if len(sealedPreparation) == 0 {
		prepared, prepareErr := preparedProvider.Prepare(ctx, request)
		if prepareErr != nil {
			return dynsecret.Credential{}, fmt.Errorf("server: prepare dynamic-secret identity in outbox worker: %w", prepareErr)
		}
		if len(prepared) == 0 {
			return dynsecret.Credential{}, errors.New("server: prepared dynamic-secret provider returned empty retry identity")
		}
		preparedLocked, lockErr := secret.NewFrom(prepared)
		secret.Wipe(prepared)
		if lockErr != nil {
			return dynsecret.Credential{}, fmt.Errorf("server: lock dynamic-secret preparation: %w", lockErr)
		}
		sealedPreparation, err = sealTenantValue(ctx, d.tenantCrypto, d.kek, m.TenantID, preparedLocked.Bytes(), dynamicSecretPreparationAAD(m.TenantID, command.ID, command.Provider))
		preparedLocked.Destroy()
		if err != nil {
			return dynsecret.Credential{}, fmt.Errorf("server: seal dynamic-secret preparation: %w", err)
		}
		if err := d.appendAndProjectID(ctx, preparedEventID, m.TenantID, projections.EventDynamicSecretLeasePrepared, projections.DynamicSecretLeasePrepared{
			TenantEpoch: command.TenantEpoch, ID: command.ID,
			Provider: command.Provider, SealedPreparation: sealedPreparation,
		}); err != nil {
			return dynsecret.Credential{}, fmt.Errorf("server: persist dynamic-secret preparation before provider call: %w", err)
		}
		record, err = d.store.GetDynamicSecretLease(ctx, m.TenantID, command.ID)
		if err != nil {
			return dynsecret.Credential{}, fmt.Errorf("server: reload canonical dynamic-secret preparation: %w", err)
		}
		if record.TenantEpoch != command.TenantEpoch || record.State != store.DynamicSecretLeasePending ||
			!bytes.Equal(record.SealedPreparation, sealedPreparation) {
			return dynsecret.Credential{}, fmt.Errorf("%w: projected dynamic-secret preparation differs from canonical event", store.ErrIdempotencyConflict)
		}
		sealedPreparation = record.SealedPreparation
	}
	if len(sealedPreparation) == 0 {
		return dynsecret.Credential{}, errors.New("server: canonical dynamic-secret preparation is empty")
	}
	prepared, err := openTenantValue(ctx, d.tenantCrypto, d.kek, m.TenantID, sealedPreparation,
		dynamicSecretPreparationAAD(m.TenantID, command.ID, command.Provider))
	if err != nil {
		return dynsecret.Credential{}, fmt.Errorf("server: open dynamic-secret preparation: %w", err)
	}
	preparedLocked, err := secret.NewFrom(prepared)
	secret.Wipe(prepared)
	if err != nil {
		return dynsecret.Credential{}, fmt.Errorf("server: lock dynamic-secret preparation: %w", err)
	}
	defer preparedLocked.Destroy()
	credential, err := preparedProvider.GeneratePrepared(ctx, request, preparedLocked.Bytes())
	if err != nil {
		return dynsecret.Credential{}, fmt.Errorf("server: generate dynamic-secret lease %s with provider %s: %w", command.ID, command.Provider, dynamicIssueDeliveryError(err))
	}
	return credential, nil
}

func (d *secretIntegrationOutboxDispatcher) recoverDynamicSecretIssued(ctx context.Context, eventID, tenantID string, command projections.DynamicSecretIssueCommand) (bool, error) {
	canonical, found, err := d.log.EventByID(ctx, eventID)
	if err != nil || !found {
		return found, err
	}
	var expectedActor *events.Actor
	if actor, ok := events.ActorFromContext(ctx); ok {
		expectedActor = &actor
	}
	if canonical.ID != eventID || canonical.Type != projections.EventDynamicSecretLeaseIssued ||
		canonical.TenantID != tenantID ||
		(canonical.SchemaVersion != projections.DynamicSecretEventSchemaVersion &&
			canonical.SchemaVersion != projections.DynamicSecretHostedIssuedSchemaVersion) ||
		canonical.Time.IsZero() || !reflect.DeepEqual(canonical.Actor, expectedActor) {
		return true, fmt.Errorf("%w: canonical dynamic-secret issued event envelope differs", store.ErrIdempotencyConflict)
	}
	issued, _, err := projections.DecodeDynamicSecretIssuedSource(canonical)
	if err != nil ||
		issued.TenantEpoch != command.TenantEpoch || issued.ID != command.ID ||
		issued.IdempotencyKey != command.IdempotencyKey || issued.RequestBinding != command.RequestBinding ||
		issued.Provider != command.Provider || issued.Role != command.Role || issued.BackendRef == "" ||
		len(issued.SealedCredential) == 0 || !dynamicSecretPersistedTimeEqual(issued.ExpiresAt, command.ExpiresAt) ||
		!dynamicSecretPersistedTimeEqual(issued.HardExpiresAt, command.HardExpiresAt) {
		return true, fmt.Errorf("%w: canonical dynamic-secret issued command differs", store.ErrIdempotencyConflict)
	}
	opened, err := openTenantValue(ctx, d.tenantCrypto, d.kek, tenantID, issued.SealedCredential,
		dynamicSecretCredentialAAD(tenantID, issued.ID, issued.Provider))
	if err != nil || len(opened) == 0 {
		secret.Wipe(opened)
		return true, fmt.Errorf("%w: canonical dynamic-secret issued credential is invalid", store.ErrIdempotencyConflict)
	}
	secret.Wipe(opened)
	if d.afterCanonicalAppend != nil {
		if err := d.afterCanonicalAppend(canonical); err != nil {
			return true, err
		}
	}
	return true, secretIntegrationProjector(d.store, d.log, d.tenantCrypto, d.kek).Apply(ctx, canonical)
}

// recoverDynamicSecretPrepared projects retained worker-created preparation
// before Prepare can run again. The ciphertext is opened only to prove it is a
// usable nonempty value bound to the exact tenant/lease/provider AAD; plaintext
// is wiped immediately and never enters retained history.
func (d *secretIntegrationOutboxDispatcher) recoverDynamicSecretPrepared(ctx context.Context, eventID, tenantID string, command projections.DynamicSecretIssueCommand) (bool, error) {
	canonical, found, err := d.log.EventByID(ctx, eventID)
	if err != nil || !found {
		return found, err
	}
	var expectedActor *events.Actor
	if actor, ok := events.ActorFromContext(ctx); ok {
		expectedActor = &actor
	}
	if canonical.ID != eventID || canonical.Type != projections.EventDynamicSecretLeasePrepared ||
		canonical.TenantID != tenantID || canonical.SchemaVersion != projections.DynamicSecretEventSchemaVersion ||
		canonical.Time.IsZero() || !reflect.DeepEqual(canonical.Actor, expectedActor) {
		return true, fmt.Errorf("%w: canonical dynamic-secret prepared event envelope differs", store.ErrIdempotencyConflict)
	}
	var prepared projections.DynamicSecretLeasePrepared
	if err := json.Unmarshal(canonical.Data, &prepared); err != nil ||
		prepared.TenantEpoch != command.TenantEpoch || prepared.ID != command.ID ||
		prepared.Provider != command.Provider || len(prepared.SealedPreparation) == 0 {
		return true, fmt.Errorf("%w: canonical dynamic-secret prepared command differs", store.ErrIdempotencyConflict)
	}
	opened, err := openTenantValue(ctx, d.tenantCrypto, d.kek, tenantID,
		prepared.SealedPreparation,
		dynamicSecretPreparationAAD(tenantID, prepared.ID, prepared.Provider))
	if err != nil || len(opened) == 0 {
		secret.Wipe(opened)
		return true, fmt.Errorf("%w: canonical dynamic-secret preparation is invalid", store.ErrIdempotencyConflict)
	}
	secret.Wipe(opened)
	if d.afterCanonicalAppend != nil {
		if err := d.afterCanonicalAppend(canonical); err != nil {
			return true, err
		}
	}
	return true, secretIntegrationProjector(d.store, d.log, d.tenantCrypto, d.kek).Apply(ctx, canonical)
}

// PostgreSQL timestamptz persists microseconds, while an immutable event/outbox
// JSON timestamp may carry nanoseconds. Bind against the exact persisted value:
// sub-microsecond bits cannot survive the read model, but a difference of one
// persisted microsecond still fails closed.
func dynamicSecretPersistedTimeEqual(persisted, command time.Time) bool {
	return persisted.UTC().Truncate(time.Microsecond).Equal(command.UTC().Truncate(time.Microsecond))
}

func (d *secretIntegrationOutboxDispatcher) bindDynamicSecretRevokeOutbox(
	ctx context.Context, m orchestrator.Message,
) (store.DynamicSecretRevokeOutboxBinding, store.DynamicSecretLease, error) {
	var lease store.DynamicSecretLease
	var binding store.DynamicSecretRevokeOutboxBinding
	if d.store == nil || d.log == nil {
		return binding, lease, errors.New("server: dynamic-secret revocation requires store, event log, and tenant epoch authority")
	}
	item, err := store.DecodeDynamicSecretRevokeOutboxBinding(m.Payload)
	if err != nil {
		return binding, lease, err
	}
	if m.Destination != dynamicSecretRevokeDestination ||
		m.IdempotencyKey != store.DynamicSecretRevokeOutboxIdempotencyKeyForAttempt(item.TenantEpoch, item.LeaseID, item.AttemptID) ||
		(m.EffectLane != "" && m.EffectLane != "dynsecret.provider:"+item.Provider) {
		return binding, lease, errors.New("server: dynamic-secret revocation outbox identity is mismatched")
	}
	_, row, err := d.store.GetDynamicSecretRevocationOutboxRow(ctx, m.TenantID, m.ID)
	defer secret.Wipe(row.Payload)
	if err != nil {
		return binding, lease, err
	}
	if row.Destination != m.Destination || row.IdempotencyKey != m.IdempotencyKey ||
		(row.EffectLane != "" && m.EffectLane != "" && row.EffectLane != m.EffectLane) || !bytes.Equal(row.Payload, m.Payload) {
		return binding, lease, errors.New("server: dynamic-secret revocation claim differs from its outbox row")
	}
	record, err := d.store.GetDynamicSecretLease(ctx, m.TenantID, item.LeaseID)
	if err != nil {
		return binding, lease, fmt.Errorf("server: load dynamic-secret revocation binding: %w", err)
	}
	if record.TenantEpoch != item.TenantEpoch || record.State != store.DynamicSecretLeaseRevoked ||
		record.RevokeOutboxID == nil ||
		record.Provider != item.Provider || record.BackendRef == "" ||
		(item.RefSource == "" && record.BackendRef != item.BackendRef) {
		return binding, lease, errors.New("server: dynamic-secret revocation outbox does not match its projected lease")
	}
	return item, record, nil
}

func (d *secretIntegrationOutboxDispatcher) recoverDynamicSecretRevocationOutcome(
	ctx context.Context, m orchestrator.Message, item store.DynamicSecretRevokeOutboxBinding, record store.DynamicSecretLease,
) (settled, failed bool, err error) {
	current := record.RevokeOutboxID != nil && *record.RevokeOutboxID == m.ID
	retained, found, err := retainedDynamicSecretRevocationOutcome(ctx, d.log, m.TenantID, item)
	if err != nil {
		return false, false, err
	}
	if !current {
		if !found || retained.Type != projections.EventDynamicSecretLeaseRevocationFailed || retained.Sequence < 2 {
			return false, false, errors.New("server: superseded revoke attempt has no exact retained failure")
		}
		request, previousAttempt, err := findRetainedDynamicSecretRevocationIntent(ctx, d.log, record, 1, retained.Sequence-1)
		if err != nil {
			return false, false, err
		}
		if request.Sequence == 0 || previousAttempt != item.AttemptID {
			return false, false, store.ErrIdempotencyConflict
		}
		if err := projections.ValidateRetainedDynamicSecretRevocationSource(ctx, d.log, request); err != nil {
			return false, false, err
		}
		return true, true, nil
	}
	switch record.RevocationStatus {
	case store.DynamicSecretRevocationCompleted:
		if found {
			var outcome projections.DynamicSecretLeaseRevocationCompleted
			if retained.Type != projections.EventDynamicSecretLeaseRevocationCompleted ||
				json.Unmarshal(retained.Data, &outcome) != nil || record.RevocationMethod != outcome.Method ||
				record.RevocationCompletedAt == nil || !dynamicSecretPersistedTimeEqual(*record.RevocationCompletedAt, retained.Time) {
				return false, false, store.ErrIdempotencyConflict
			}
		}
		return true, false, nil
	case store.DynamicSecretRevocationFailed:
		if found {
			var outcome projections.DynamicSecretLeaseFailure
			if retained.Type != projections.EventDynamicSecretLeaseRevocationFailed ||
				json.Unmarshal(retained.Data, &outcome) != nil || record.LastError != outcome.Error ||
				!dynamicSecretPersistedTimeEqual(record.UpdatedAt, retained.Time) {
				return false, false, store.ErrIdempotencyConflict
			}
		}
		return true, true, nil
	case store.DynamicSecretRevocationPending:
		if !found {
			return false, false, nil
		}
		// CR-686: project the exact retained completion, including Method. A
		// reconstructed completion would conflict with the append-only event.
		if err := secretIntegrationProjector(d.store, d.log, d.tenantCrypto, d.kek).Apply(ctx, retained); err != nil {
			return false, false, err
		}
		return true, retained.Type == projections.EventDynamicSecretLeaseRevocationFailed, nil
	default:
		return false, false, errors.New("server: dynamic-secret revocation has an invalid projected status")
	}
}

// Wake only for a PAM lease after the outcome has been projected. This is
// a scheduling hint. The broker independently reads the bound lease before
// it records success or failure. The prefix alone never authorizes an action.
func (d *secretIntegrationOutboxDispatcher) notifyPAMRevocation(record store.DynamicSecretLease, err error) {
	if err == nil && d.wakePAMRevocations != nil && strings.HasPrefix(record.IdempotencyKey, "pam-") {
		d.wakePAMRevocations()
	}
}

func (d *secretIntegrationOutboxDispatcher) revokeDynamicSecret(ctx context.Context, m orchestrator.Message) error {
	item, record, err := d.bindDynamicSecretRevokeOutbox(ctx, m)
	if err != nil {
		return err
	}
	if settled, failed, err := d.recoverDynamicSecretRevocationOutcome(ctx, m, item, record); err != nil || settled {
		d.notifyPAMRevocation(record, err)
		if err == nil && failed {
			return errors.New("server: refusing provider call for failed dynamic-secret revocation")
		}
		return err
	}
	outcomeID := item.LeaseID
	if item.AttemptID != "" {
		outcomeID = item.AttemptID
	}
	completedEventID := dynamicSecretEventID(
		m.TenantID, item.TenantEpoch, "provider-revocation-completed", outcomeID)
	for _, provider := range d.dynamicProvidersForTenant(m.TenantID) {
		if provider.Name() == item.Provider {
			reference, err := d.dynamicSecretRevokeReference(ctx, m.TenantID, provider, record)
			if err != nil {
				return err
			}
			method, err := d.revokeDynamicSecretAtProvider(ctx, m.TenantID, provider, record, reference)
			if err != nil {
				if errors.Is(err, dynsecret.ErrNativeExpiryPending) {
					// The provider did no remote I/O. Keep revocation visibly
					// pending until the credential's own expiry, without using
					// the retry budget or claiming early invalidation.
					if expiration, ok := dynsecret.NativeExpiration(reference); ok {
						return orchestrator.DeferDeliveryUntil(err, expiration)
					}
					return orchestrator.DeferDelivery(err)
				}
				return fmt.Errorf("server: revoke dynamic-secret lease %s with provider %s: %w", item.LeaseID, item.Provider, err)
			}
			err = d.appendAndProjectID(ctx, completedEventID, m.TenantID, projections.EventDynamicSecretLeaseRevocationCompleted, projections.DynamicSecretLeaseRevocationCompleted{
				TenantEpoch: item.TenantEpoch, ID: item.LeaseID, AttemptID: item.AttemptID, Method: method,
			})
			d.notifyPAMRevocation(record, err)
			return err
		}
	}
	return fmt.Errorf("server: dynamic-secret provider %q is not configured for tenant", item.Provider)
}

// revokeDynamicSecretAtProvider presents the lease's retained credential to a
// provider that revokes that way (an OAuth access token, RFC 7009, A239) and
// otherwise revokes by the provider reference alone. method is how the
// credential ended, for a provider that says (N3; GitHub App and OAuth
// tokens, OD-5).
func (d *secretIntegrationOutboxDispatcher) revokeDynamicSecretAtProvider(ctx context.Context, tenantID string, provider dynsecret.Provider, record store.DynamicSecretLease, backendRef string) (method string, err error) {
	revoker, ok := provider.(interface {
		RevokeCredential(context.Context, string, []byte) error
	})
	if !ok || len(record.RevocationSealedCredential) == 0 {
		if methodRevoker, ok := provider.(dynsecret.MethodRevoker); ok {
			return methodRevoker.RevokeMethod(ctx, backendRef)
		}
		return "", provider.Revoke(ctx, backendRef)
	}
	credential, err := openTenantValue(ctx, d.tenantCrypto, d.kek, tenantID, record.RevocationSealedCredential,
		dynamicSecretCredentialAAD(tenantID, record.ID, record.Provider))
	if err != nil {
		return "", fmt.Errorf("server: open the credential dynamic-secret lease %s is revoked with: %w", record.ID, err)
	}
	defer secret.Wipe(credential)
	if methodRevoker, ok := provider.(interface {
		RevokeCredentialMethod(context.Context, string, []byte) (string, error)
	}); ok {
		return methodRevoker.RevokeCredentialMethod(ctx, backendRef, credential)
	}
	return "", revoker.RevokeCredential(ctx, backendRef, credential)
}

func (d *secretIntegrationOutboxDispatcher) deliverSecretSync(ctx context.Context, m orchestrator.Message) error {
	if d.kek == nil {
		return orchestrator.DefiniteNoEffect(errors.New("server: secret-sync delivery requires a KEK"))
	}
	targetID := strings.TrimPrefix(m.Destination, secretSyncDestinationPrefix)
	if targetID == "" {
		return orchestrator.DefiniteNoEffect(errors.New("server: secret-sync destination target is empty"))
	}
	var payload secretSyncOutboxPayload
	if err := json.Unmarshal(m.Payload, &payload); err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: decode secret-sync delivery: %w", err))
	}
	if payload.ID == "" || payload.Key == "" || payload.Target != targetID || len(payload.Sealed) == 0 {
		return orchestrator.DefiniteNoEffect(errors.New("server: secret-sync delivery payload is incomplete or target-mismatched"))
	}
	attempts := m.Attempts
	if attempts < 1 {
		attempts = 1
	}
	var projected store.SecretSyncJob
	if d.store != nil {
		var loadErr error
		projected, loadErr = d.store.GetSecretSyncJob(ctx, m.TenantID, payload.ID)
		if loadErr != nil {
			return fmt.Errorf("server: load secret-sync command binding: %w", loadErr)
		}
		if projected.OutboxID != m.ID || projected.Target != targetID || projected.RemoteKey != payload.Key || projected.IdempotencyKey != m.IdempotencyKey || projected.RequestBinding != payload.RequestBinding {
			return orchestrator.DefiniteNoEffect(errors.New("server: secret-sync outbox does not match its projected command"))
		}
		if projected.TargetOrder > 0 {
			if d.log == nil {
				return orchestrator.DefiniteNoEffect(errors.New("server: event-derived secret-sync delivery requires retained event history"))
			}
			if err := validateProjectedSecretSyncSourceWithCustody(ctx, d.store, d.log, d.tenantCrypto, projected, payload); err != nil {
				return orchestrator.DefiniteNoEffect(err)
			}
		} else if projected.Status == store.SecretSyncJobPending {
			return orchestrator.DefiniteNoEffect(errors.New("server: migration-derived secret-sync command cannot remain pending"))
		}
		switch projected.Status {
		case store.SecretSyncJobDelivered:
			return nil
		case store.SecretSyncJobFailed:
			// The terminal domain event is already canonical. A rebuilt/purged
			// outbox row is cleanup only: ACK it without target lookup, secret open,
			// retry budget, or circuit pollution.
			return nil
		case store.SecretSyncJobPending:
		default:
			return orchestrator.DefiniteNoEffect(fmt.Errorf("server: secret-sync job has invalid projected status %q", projected.Status))
		}
		deliveredID := store.SecretSyncDeliveredEventID(m.TenantID, payload.ID)
		failedID := store.SecretSyncFailedEventID(m.TenantID, payload.ID)
		deliveredEvent, deliveredFound, deliveredErr := d.log.EventByID(ctx, deliveredID)
		if deliveredErr != nil {
			return deliveredErr
		}
		failedEvent, failedFound, failedErr := d.log.EventByID(ctx, failedID)
		if failedErr != nil {
			return failedErr
		}
		if deliveredFound && failedFound {
			return fmt.Errorf("%w: retained secret-sync history contains both delivered and failed outcomes", store.ErrIdempotencyConflict)
		}
		if deliveredFound {
			return d.validateAndProjectSecretSyncEvidence(ctx, deliveredEvent, m.TenantID,
				projections.EventSecretSyncDelivered, projections.SecretSyncDelivered{
					ID: payload.ID, TenantEpoch: projected.TenantEpoch, Attempts: attempts,
				})
		}
		if failedFound {
			return d.validateAndProjectSecretSyncEvidence(ctx, failedEvent, m.TenantID,
				projections.EventSecretSyncFailed, projections.SecretSyncFailed{
					ID: payload.ID, TenantEpoch: projected.TenantEpoch, Attempts: attempts,
				})
		}
		blocked, blockErr := d.store.SecretSyncHasOlderNonterminal(ctx, m.TenantID, targetID, m.ID)
		if blockErr != nil {
			return fmt.Errorf("server: check older secret-sync command: %w", blockErr)
		}
		if blocked {
			return orchestrator.DeferDelivery(errors.New("server: older secret-sync command for this target is still pending"))
		}
	}
	target := d.secretSyncTarget(m.TenantID, targetID)
	if target == nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: secret-sync target %q is not configured for tenant", targetID))
	}
	value, err := openTenantValue(ctx, d.tenantCrypto, d.kek, m.TenantID, payload.Sealed, secretSyncAAD(m.TenantID, targetID, payload.ID, payload.Key))
	if err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: open secret-sync delivery: %w", err))
	}
	mac, ok := d.kek.(secretCommandMAC)
	if !ok {
		secret.Wipe(value)
		return errors.New("server: secret-sync value digest key is unavailable")
	}
	match, err := secretsync.ValueMatchesDigest(mac.KeyedDigest, m.TenantID, projected.ID, value, projected.ValueDigest)
	if err != nil {
		secret.Wipe(value)
		return err
	}
	if d.store != nil && !match {
		secret.Wipe(value)
		return orchestrator.DefiniteNoEffect(errors.New("server: secret-sync sealed payload digest does not match its projected command"))
	}
	locked, err := secret.NewFrom(value)
	secret.Wipe(value)
	if err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: lock secret-sync delivery value: %w", err))
	}
	defer locked.Destroy()
	if d.beforeSecretSyncReceiverAuthority != nil {
		if err := d.beforeSecretSyncReceiverAuthority(ctx, payload); err != nil {
			return err
		}
	}
	if stopped, err := d.stopAtForeignValue(ctx, m, projected, target, locked.Bytes()); stopped || err != nil {
		return err
	}
	if err := d.deliverSecretSyncReceiver(ctx, m, projected, payload, targetID, target, locked.Bytes()); err != nil {
		if errors.Is(err, errSecretSyncReceiverNoDelivery) {
			return nil
		}
		return refusedByTarget(ctx, d.store, m, "writing "+payload.Key+" to the target "+targetID, err)
	}
	if d.afterSecretSyncDelivery != nil {
		if err := d.afterSecretSyncDelivery(ctx, payload); err != nil {
			return err
		}
	}
	if err := d.appendAndProjectSecretSyncEvidence(ctx, store.SecretSyncDeliveredEventID(m.TenantID, payload.ID), m.TenantID, projections.EventSecretSyncDelivered, projections.SecretSyncDelivered{
		ID: payload.ID, TenantEpoch: projected.TenantEpoch, Attempts: attempts,
	}); err != nil {
		return err
	}
	// A delivery that needed more than one receiver start keeps its target lane
	// closed until the receiver state is proved; read it back now so the next
	// version does not wait for an operator.
	return d.settleSecretSyncAfterDelivery(ctx, m.TenantID, payload.ID)
}

// deliverSecretSyncReceiver keeps the receiver-start CAS and the external call
// adjacent. No SQL or history lock spans the request. A configured HTTP pusher
// commits the CAS after dial and before request bytes; a direct pusher uses the
// conservative pre-call path.
func (d *secretIntegrationOutboxDispatcher) deliverSecretSyncReceiver(
	ctx context.Context, m orchestrator.Message, projected store.SecretSyncJob,
	payload secretSyncOutboxPayload, targetID string, target *secretsync.Target, value []byte,
) error {
	var receiverToken atomic.Int64
	var beginCalled atomic.Bool
	var deliveryErr error
	if target.HasReceiverBoundary() {
		// Each configured HTTP target owns a fresh, non-reusing transport. Its
		// dial hook commits this authority only after a socket connects and
		// before the transport can send request bytes. A refused dial has no
		// possible receiver effect and cannot poison the next target order.
		deliveryErr = target.DeliverOperationAtReceiverBoundary(ctx, payload.ID, payload.Key,
			value, func(beginCtx context.Context) error {
				beginCalled.Store(true)
				token, proceed, err := d.beginSecretSyncReceiverIO(beginCtx, m, projected)
				receiverToken.Store(token)
				if err != nil {
					return err
				}
				if !proceed {
					return errSecretSyncReceiverNoDelivery
				}
				return nil
			})
		if errors.Is(deliveryErr, errSecretSyncReceiverNoDelivery) {
			return errSecretSyncReceiverNoDelivery
		}
		if deliveryErr != nil && !beginCalled.Load() && !errors.Is(deliveryErr, cloudauth.ErrOfflineDisabled) {
			return orchestrator.DefiniteNoEffect(fmt.Errorf("server: secret-sync target stopped before receiver connection: %w", deliveryErr))
		}
		if deliveryErr == nil && receiverToken.Load() == 0 {
			return errors.New("server: configured secret-sync target returned success without receiver-start authority")
		}
	} else {
		token, proceed, err := d.beginSecretSyncReceiverIO(ctx, m, projected)
		if err != nil {
			return err
		}
		if !proceed {
			return errSecretSyncReceiverNoDelivery
		}
		receiverToken.Store(token)
		deliveryErr = target.DeliverOperation(ctx, payload.ID, payload.Key, value)
	}
	if err := deliveryErr; err != nil {
		if errors.Is(err, cloudauth.ErrOfflineDisabled) {
			provider := cloudauth.OfflineProvider(err)
			if provider == "" {
				provider = "Cloud"
			}
			if terminalErr := d.terminalizeSecretSyncFailure(ctx, m, projected, err,
				provider+" workload identity disabled by air-gap policy", receiverToken.Load(), false); terminalErr != nil {
				return terminalErr
			}
			return errSecretSyncReceiverNoDelivery
		}
		// The receiver may have committed before the result was lost. A readback
		// under the same operation ID proves it without sending the value again;
		// a target that cannot read back leaves the retry to the same operation ID.
		if receiverToken.Load() > 0 {
			if state, readErr := target.ReconcileOperation(ctx, payload.ID, payload.Key, value); readErr == nil && state == secretsync.ReceiverStateMatches {
				return nil
			}
		}
		return fmt.Errorf("server: deliver secret-sync job %s to %s: %w", payload.ID, targetID, err)
	}
	return nil
}

// secretSyncTarget resolves tenant-owned targets before the worker opens the
// sealed value. The fallback exists only for the legacy single-tenant wiring.
func (d *secretIntegrationOutboxDispatcher) secretSyncTarget(tenantID, targetID string) *secretsync.Target {
	if d.syncTargets != nil {
		return d.syncTargets.ForTenant(tenantID)[targetID]
	}
	return d.fallbackSyncTargets[targetID]
}

// validateProjectedSecretSyncSource treats the exact event at target_order as
// command authority. This closes the final gap left by SQL triggers: the app role
// may enqueue a pending row, but it cannot make a worker perform I/O unless every
// executable byte is also present in retained AN-2 history. Embedded rotation
// syncs are authorized by their parent application-secret mutation event.
func validateProjectedSecretSyncSource(
	ctx context.Context,
	log *events.Log,
	job store.SecretSyncJob,
	outbox secretSyncOutboxPayload,
) error {
	return validateProjectedSecretSyncSourcePair(ctx, log, job, outbox, nil)
}

// validateProjectedSecretSyncSourceWithCustody pins the canonical history and
// key state through its authenticated comparison. B survives an outer session
// loss until this proof transaction has actually committed or rolled back.
func validateProjectedSecretSyncSourceWithCustody(
	ctx context.Context, st *store.Store, log *events.Log, access tenantseal.Access,
	job store.SecretSyncJob, outbox secretSyncOutboxPayload,
) error {
	return withProjectedSecretSyncSourceCustody(ctx, st, log, access, job.TenantID,
		func(readCtx context.Context, verify func([]byte, []byte, []byte) (bool, error)) error {
			return validateProjectedSecretSyncSourcePair(readCtx, log, job, outbox, verify)
		})
}

func withProjectedSecretSyncSourceCustody(
	ctx context.Context, st *store.Store, log *events.Log, access tenantseal.Access, tenantID string,
	check func(context.Context, func([]byte, []byte, []byte) (bool, error)) error,
) error {
	if st == nil || log == nil || access == nil || tenantID == "" || check == nil {
		return errors.New("server: secret-sync source custody is unavailable")
	}
	return st.WithGlobalKeyStateAdmission(ctx, store.KeyStateShared, func(admitted context.Context) error {
		return log.WithHistoryRead(admitted, func(readCtx context.Context) error {
			tx, err := st.SystemPool().Begin(readCtx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			if err := st.LockGlobalKeyStateCommitTx(readCtx, tx, store.KeyStateShared); err != nil {
				return err
			}
			if err := check(readCtx,
				func(before, after, aad []byte) (bool, error) {
					return tenantseal.VerifyRewrapPair(readCtx, access, tenantID, before, after, aad)
				}); err != nil {
				return err
			}
			if err := st.AssertGlobalKeyStateAdmissionAlive(readCtx); err != nil {
				return err
			}
			return tx.Commit(readCtx)
		})
	})
}

func validateProjectedSecretSyncSourcePair(
	ctx context.Context, log *events.Log, job store.SecretSyncJob, outbox secretSyncOutboxPayload,
	verify func(before, after, aad []byte) (bool, error),
) error {
	if job.TargetOrder <= 0 {
		return errors.New("server: event-derived secret-sync source order is invalid")
	}
	source, found, err := log.EventAtSequence(ctx, uint64(job.TargetOrder)) // #nosec G115 -- positive int64 is exactly representable as uint64.
	if err != nil {
		return fmt.Errorf("server: read canonical secret-sync queued source: %w", err)
	}
	if !found || source.TenantID != job.TenantID || source.Sequence != uint64(job.TargetOrder) { // #nosec G115 -- positive int64 is exactly representable as uint64.
		return fmt.Errorf("%w: secret-sync job %s has no event at its projected order", store.ErrIdempotencyConflict, job.ID)
	}
	var queued projections.SecretSyncQueued
	switch source.Type {
	case projections.EventSecretSyncQueued:
		if source.ID != store.SecretSyncQueuedEventID(job.TenantID, job.ID) ||
			source.SchemaVersion != projections.SecretSyncEventSchemaVersion {
			return fmt.Errorf("%w: secret-sync queued source envelope differs", store.ErrIdempotencyConflict)
		}
		if err := json.Unmarshal(source.Data, &queued); err != nil {
			return fmt.Errorf("%w: secret-sync queued source payload is invalid", store.ErrIdempotencyConflict)
		}
	case projections.EventApplicationSecretCreated, projections.EventApplicationSecretRotated,
		projections.EventApplicationSecretRecovered, projections.EventApplicationSecretDeleted:
		if source.SchemaVersion != projections.ApplicationSecretMutationSchemaVersion {
			return fmt.Errorf("%w: embedded secret-sync source schema differs", store.ErrIdempotencyConflict)
		}
		var mutation projections.ApplicationSecretMutation
		if err := json.Unmarshal(source.Data, &mutation); err != nil || mutation.Sync == nil ||
			mutation.TenantEpoch != job.TenantEpoch {
			return fmt.Errorf("%w: embedded secret-sync source payload is invalid", store.ErrIdempotencyConflict)
		}
		queued = *mutation.Sync
		if queued.TenantEpoch != "" && queued.TenantEpoch != mutation.TenantEpoch {
			return fmt.Errorf("%w: embedded secret-sync source epoch differs", store.ErrIdempotencyConflict)
		}
		queued.TenantEpoch = mutation.TenantEpoch
	default:
		return fmt.Errorf("%w: secret-sync projected order names %s, not a queued command", store.ErrIdempotencyConflict, source.Type)
	}
	if queued.TenantEpoch != job.TenantEpoch || queued.ID != job.ID ||
		queued.SecretName != job.SecretName || queued.SecretVersion != job.SecretVersion ||
		queued.Target != job.Target || queued.RemoteKey != job.RemoteKey ||
		queued.ValueDigest != job.ValueDigest || queued.IdempotencyKey != job.IdempotencyKey ||
		queued.RequestBinding != job.RequestBinding || outbox.ID != queued.ID ||
		outbox.Key != queued.RemoteKey || outbox.Target != queued.Target ||
		outbox.RequestBinding != queued.RequestBinding {
		return fmt.Errorf("%w: projected/outbox secret-sync command differs from retained queued source", store.ErrIdempotencyConflict)
	}
	if !bytes.Equal(outbox.Sealed, queued.Sealed) {
		if verify == nil {
			return fmt.Errorf("%w: projected/outbox sealed secret-sync source differs", store.ErrIdempotencyConflict)
		}
		same, err := verify(queued.Sealed, outbox.Sealed,
			secretSyncAAD(job.TenantID, job.Target, job.ID, job.RemoteKey))
		if err != nil {
			return fmt.Errorf("server: authenticate retained secret-sync pair: %w", err)
		}
		if !same {
			return fmt.Errorf("%w: retained secret-sync pair has different payload", store.ErrIdempotencyConflict)
		}
	}
	return nil
}

type secretSyncTerminalOutcome uint8

const (
	secretSyncTerminalNone secretSyncTerminalOutcome = iota
	secretSyncTerminalDelivered
	secretSyncTerminalFailed
)

var errSecretSyncTerminalRetained = errors.New("server: retained secret-sync terminal event won before receiver I/O")

var errSecretSyncTenantOffboardRetained = errors.New("server: retained tenant offboard won before secret-sync receiver I/O")

// beginSecretSyncReceiverIO is the last authority step before receiver request
// bytes: configured HTTP targets call it after a successful socket dial, while
// direct/embedded pushers call it before DeliverOperation. The fixed history
// read is outermost. Begin then takes lifecycle, terminal-choice, tenant, epoch,
// and receiver-row locks in one short SQL transaction. The token is committed
// before the transport can send a request, and no SQL/history lock spans that
// request.
func (d *secretIntegrationOutboxDispatcher) beginSecretSyncReceiverIO(
	ctx context.Context,
	m orchestrator.Message,
	job store.SecretSyncJob,
) (token int64, proceed bool, err error) {
	if d.store == nil && d.log == nil {
		return 0, true, nil // narrow embed/test compatibility.
	}
	if d.store == nil || d.log == nil {
		return 0, false, errors.New("server: secret-sync receiver authority requires store and retained event history")
	}
	err = d.store.WithPrivacyRecoveryBarrier(ctx, m.TenantID, "secret-sync receiver begin", func(privacyCtx context.Context) error {
		return d.log.WithHistoryRead(privacyCtx, func(readCtx context.Context) error {
			authority, loadErr := d.store.SecretSyncReceiverAuthority(readCtx, m.TenantID, job.ID)
			if errors.Is(loadErr, pgx.ErrNoRows) {
				return nil
			}
			if loadErr != nil {
				return loadErr
			}
			attempts := m.Attempts
			if attempts < authority.OutboxAttempts {
				attempts = authority.OutboxAttempts
			}
			if attempts < 1 {
				attempts = 1
			}

			var (
				retained events.Event
				outcome  secretSyncTerminalOutcome
			)
			guard := func(guardCtx context.Context, registration store.TenantRegistrationSnapshot) error {
				var guardErr error
				outcome, retained, guardErr = d.probeSecretSyncTerminalRetained(
					guardCtx, m.TenantID, job.ID)
				if guardErr != nil {
					return guardErr
				}
				if outcome != secretSyncTerminalNone {
					return errSecretSyncTerminalRetained
				}
				offboarded, guardErr := d.probeSecretSyncTenantOffboardRetained(
					guardCtx, m.TenantID, registration)
				if guardErr != nil {
					return guardErr
				}
				if offboarded {
					return errSecretSyncTenantOffboardRetained
				}
				return nil
			}
			var beginErr error
			token, proceed, beginErr = d.store.BeginSecretSyncReceiverIO(
				readCtx, m.TenantID, job.TenantEpoch, job.ID, m.ID, guard)
			if errors.Is(beginErr, errSecretSyncTerminalRetained) {
				proceed = false
				switch outcome {
				case secretSyncTerminalDelivered:
					return d.validateAndProjectSecretSyncEvidence(readCtx, retained, m.TenantID,
						projections.EventSecretSyncDelivered, projections.SecretSyncDelivered{
							ID: job.ID, TenantEpoch: job.TenantEpoch, Attempts: attempts,
						})
				case secretSyncTerminalFailed:
					return d.validateAndProjectSecretSyncEvidence(readCtx, retained, m.TenantID,
						projections.EventSecretSyncFailed, projections.SecretSyncFailed{
							ID: job.ID, TenantEpoch: job.TenantEpoch, Attempts: attempts,
						})
				default:
					return fmt.Errorf("%w: retained secret-sync terminal outcome is invalid", store.ErrIdempotencyConflict)
				}
			}
			if errors.Is(beginErr, errSecretSyncTenantOffboardRetained) {
				proceed = false
				// The retained lifecycle event is authoritative even when its SQL
				// projection rolled back. Keep this old command pending until the
				// offboard producer resumes and removes the tenant; it must never
				// become a new secret-sync failure after the offboard event.
				return orchestrator.DeferDelivery(beginErr)
			}
			if beginErr != nil || proceed {
				return beginErr
			}

			authority, loadErr = d.store.SecretSyncReceiverAuthority(readCtx, m.TenantID, job.ID)
			if errors.Is(loadErr, pgx.ErrNoRows) {
				return nil
			}
			if loadErr != nil {
				return loadErr
			}
			if authority.JobStatus != store.SecretSyncJobPending {
				return fmt.Errorf("%w: terminal secret-sync SQL fact has no retained terminal event", store.ErrIdempotencyConflict)
			}
			if authority.EffectState != store.SecretSyncReceiverFailureAuthorized {
				return nil
			}
			// A worker may crash after committing failure authority but before the
			// deterministic event append. Complete that zero-I/O transition; never
			// reinterpret it as permission to call the receiver.
			return d.store.WithSecretSyncTerminalChoiceLock(
				readCtx, m.TenantID, job.ID, func(lockCtx context.Context) error {
					return d.appendAndProjectSecretSyncEvidenceLocked(lockCtx,
						store.SecretSyncFailedEventID(m.TenantID, job.ID), m.TenantID,
						projections.EventSecretSyncFailed, projections.SecretSyncFailed{
							ID: job.ID, TenantEpoch: job.TenantEpoch,
							Attempts: authority.FailureAttempts, Error: authority.FailureDetail,
						})
				})
		})
	})
	return token, proceed, err
}

// terminalizeSecretSyncFailure retains failed only when durable command-global
// authority proves every worker generation stopped without a receiver effect.
// terminalCallback distinguishes the generic outbox failure callback: that path
// must return DeliveryDeferred when a delivered winner or ambiguity is observed so
// it cannot dead-letter the row behind opposite terminal evidence.
func (d *secretIntegrationOutboxDispatcher) terminalizeSecretSyncFailure(
	ctx context.Context,
	m orchestrator.Message,
	job store.SecretSyncJob,
	cause error,
	closedError string,
	receiverToken int64,
	terminalCallback bool,
) error {
	if d.store == nil || d.log == nil {
		return errors.New("server: secret-sync terminal failure requires store and retained event history")
	}
	return d.store.WithPrivacyRecoveryBarrier(ctx, m.TenantID, "secret-sync terminal failure", func(privacyCtx context.Context) error {
		return d.log.WithHistoryRead(privacyCtx, func(readCtx context.Context) error {
			return d.store.WithSecretSyncTerminalChoiceLock(readCtx, m.TenantID, job.ID, func(lockCtx context.Context) error {
				authority, err := d.store.SecretSyncReceiverAuthority(lockCtx, m.TenantID, job.ID)
				if err != nil {
					return err
				}
				attempts := m.Attempts
				if attempts < authority.OutboxAttempts {
					attempts = authority.OutboxAttempts
				}
				if attempts < 1 {
					return errors.New("server: terminal secret-sync failure requires a positive attempt count")
				}
				outcome, err := d.probeAndProjectSecretSyncTerminalLocked(lockCtx, m.TenantID, job, attempts)
				if err != nil {
					return err
				}
				switch outcome {
				case secretSyncTerminalDelivered:
					if terminalCallback {
						return orchestrator.DeferDelivery(cause)
					}
					return nil
				case secretSyncTerminalFailed:
					return nil
				}

				if authority.JobStatus != store.SecretSyncJobPending {
					return fmt.Errorf("%w: terminal secret-sync SQL fact has no retained terminal event", store.ErrIdempotencyConflict)
				}
				authorized := false
				if receiverToken == 0 {
					authorized, err = d.store.AuthorizeSecretSyncPreIOFailure(lockCtx, m.TenantID, job.ID, m.ID, closedError, attempts)
				} else {
					authorized, err = d.store.AuthorizeSecretSyncOnlyStartedNoEffect(lockCtx, m.TenantID, job.ID, m.ID, receiverToken, closedError, attempts)
				}
				if err != nil {
					return err
				}
				if !authorized {
					if terminalCallback {
						return orchestrator.DeferDelivery(cause)
					}
					return errors.New("server: secret-sync failure remains ambiguous across receiver generations")
				}
				if d.afterSecretSyncFailureAuthority != nil {
					authority, err := d.store.SecretSyncReceiverAuthority(lockCtx, m.TenantID, job.ID)
					if err != nil {
						return err
					}
					if err := d.afterSecretSyncFailureAuthority(lockCtx, authority); err != nil {
						return err
					}
				}
				return d.appendAndProjectSecretSyncEvidenceLocked(lockCtx,
					store.SecretSyncFailedEventID(m.TenantID, job.ID), m.TenantID,
					projections.EventSecretSyncFailed, projections.SecretSyncFailed{
						ID: job.ID, TenantEpoch: job.TenantEpoch, Attempts: attempts, Error: closedError,
					})
			})
		})
	})
}

// probeAndProjectSecretSyncTerminalLocked closes the append-before-projection
// crash window at the last pre-I/O gate. The caller holds the command advisory
// lock, so no new terminal event can appear between this dual-ID probe and the
// receiver-start transition.
func (d *secretIntegrationOutboxDispatcher) probeAndProjectSecretSyncTerminalLocked(
	ctx context.Context,
	tenantID string,
	job store.SecretSyncJob,
	attempts int,
) (secretSyncTerminalOutcome, error) {
	outcome, canonical, err := d.probeSecretSyncTerminalRetained(ctx, tenantID, job.ID)
	if err != nil {
		return secretSyncTerminalNone, err
	}
	switch outcome {
	case secretSyncTerminalDelivered:
		err = d.validateAndProjectSecretSyncEvidence(ctx, canonical, tenantID,
			projections.EventSecretSyncDelivered, projections.SecretSyncDelivered{
				ID: job.ID, TenantEpoch: job.TenantEpoch, Attempts: attempts,
			})
		return secretSyncTerminalDelivered, err
	case secretSyncTerminalFailed:
		err = d.validateAndProjectSecretSyncEvidence(ctx, canonical, tenantID,
			projections.EventSecretSyncFailed, projections.SecretSyncFailed{
				ID: job.ID, TenantEpoch: job.TenantEpoch, Attempts: attempts,
			})
		return secretSyncTerminalFailed, err
	default:
		return secretSyncTerminalNone, nil
	}
}

// probeSecretSyncTerminalRetained is read-only so BeginSecretSyncReceiverIO may
// invoke it after taking lifecycle and terminal locks without trying to open a
// nested projection transaction. The caller projects only after Begin's SQL
// transaction has committed or rolled back.
func (d *secretIntegrationOutboxDispatcher) probeSecretSyncTerminalRetained(
	ctx context.Context,
	tenantID, jobID string,
) (secretSyncTerminalOutcome, events.Event, error) {
	deliveredEvent, deliveredFound, err := d.log.EventByID(
		ctx, store.SecretSyncDeliveredEventID(tenantID, jobID))
	if err != nil {
		return secretSyncTerminalNone, events.Event{}, err
	}
	failedEvent, failedFound, err := d.log.EventByID(
		ctx, store.SecretSyncFailedEventID(tenantID, jobID))
	if err != nil {
		return secretSyncTerminalNone, events.Event{}, err
	}
	if deliveredFound && failedFound {
		return secretSyncTerminalNone, events.Event{}, fmt.Errorf(
			"%w: retained secret-sync history contains both delivered and failed outcomes",
			store.ErrIdempotencyConflict)
	}
	if deliveredFound {
		return secretSyncTerminalDelivered, deliveredEvent, nil
	}
	if failedFound {
		return secretSyncTerminalFailed, failedEvent, nil
	}
	return secretSyncTerminalNone, events.Event{}, nil
}

// probeSecretSyncTenantOffboardRetained closes the Append-success/SQL-rollback
// gap for tenant offboarding. The caller holds the current registration's shared
// lifecycle fence, so an offboard cannot append after this check until the
// receiver-start transaction commits. If the deterministic event is already
// retained, SQL is stale and no command from that registration may cross the
// external receiver boundary.
func (d *secretIntegrationOutboxDispatcher) probeSecretSyncTenantOffboardRetained(
	ctx context.Context,
	tenantID string,
	registration store.TenantRegistrationSnapshot,
) (bool, error) {
	if d.log == nil || tenantID == "" || !registration.Exists ||
		registration.EventSeq == 0 || registration.Name == "" {
		return false, fmt.Errorf("%w: secret-sync tenant registration authority is incomplete",
			store.ErrIdempotencyConflict)
	}
	registered, found, err := d.log.EventAtSequence(ctx, registration.EventSeq)
	if err != nil {
		return false, err
	}
	if !found || registered.ID == "" || registered.Sequence != registration.EventSeq ||
		registered.Type != projections.EventTenantRegistered || registered.TenantID != tenantID ||
		registered.Time.IsZero() {
		return false, fmt.Errorf("%w: live tenant registration has no exact retained envelope",
			store.ErrIdempotencyConflict)
	}
	if err := projections.ValidateSchemaVersion(registered); err != nil {
		return false, err
	}
	var registeredPayload struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(registered.Data, &registeredPayload); err != nil ||
		registeredPayload.Name != registration.Name {
		return false, fmt.Errorf("%w: live tenant registration payload differs from SQL",
			store.ErrIdempotencyConflict)
	}

	offboardID := projections.TenantOffboardEventID(tenantID, registered.ID)
	offboarded, found, err := d.log.EventByID(ctx, offboardID)
	if err != nil || !found {
		return false, err
	}
	if offboarded.ID != offboardID || offboarded.Type != projections.EventTenantOffboarded ||
		offboarded.TenantID != tenantID || offboarded.Sequence <= registered.Sequence ||
		offboarded.Time.IsZero() {
		return false, fmt.Errorf("%w: retained tenant offboard envelope differs",
			store.ErrIdempotencyConflict)
	}
	if err := projections.ValidateSchemaVersion(offboarded); err != nil {
		return false, err
	}
	var offboardPayload struct {
		RowsDeleted int `json:"rows_deleted"`
	}
	if err := json.Unmarshal(offboarded.Data, &offboardPayload); err != nil ||
		offboardPayload.RowsDeleted < 0 {
		return false, fmt.Errorf("%w: retained tenant offboard payload is invalid",
			store.ErrIdempotencyConflict)
	}
	return true, nil
}

// appendAndProjectSecretSyncEvidence freezes the first successful worker claim's
// attempt count in retained history. Attempts is delivery bookkeeping, not part of
// the receiver command: after an append/projection crash, the next real outbox
// claim has a larger count. Rebuilding JSON from that larger count would collide
// with the deterministic event ID after JetStream's duplicate window. Recovery
// therefore validates the stable evidence fields exactly and reprojects the
// retained canonical count, while also rejecting a non-monotonic retry.
func (d *secretIntegrationOutboxDispatcher) appendAndProjectSecretSyncEvidence(ctx context.Context, eventID, tenantID, eventType string, payload any) error {
	if d.store == nil && d.log == nil {
		return nil // narrow embed/test compatibility; production wires both.
	}
	if d.store == nil || d.log == nil {
		return errors.New("server: secret-sync delivery evidence requires store and event log")
	}
	jobID := ""
	switch expected := payload.(type) {
	case projections.SecretSyncDelivered:
		jobID = expected.ID
	case projections.SecretSyncFailed:
		jobID = expected.ID
	}
	if jobID == "" {
		return errors.New("server: secret-sync terminal evidence payload is invalid")
	}
	if err := d.store.WithPrivacyRecoveryBarrier(ctx, tenantID, "secret-sync terminal event", func(privacyCtx context.Context) error {
		return d.log.WithHistoryRead(privacyCtx, func(readCtx context.Context) error {
			return d.store.WithSecretSyncTerminalChoiceLock(readCtx, tenantID, jobID, func(lockCtx context.Context) error {
				return d.appendAndProjectSecretSyncEvidenceLocked(lockCtx, eventID, tenantID, eventType, payload)
			})
		})
	}); err != nil {
		return err
	}
	if eventType == projections.EventSecretSyncDelivered {
		d.observeSyncDelivery(ctx, tenantID, jobID)
	}
	return nil
}

// observeSyncDelivery counts a delivered job as its target's consumer read
// of the version it delivered (P6-L4): the target's consumers read the secret
// there, never through trstctl, so the delivery is the only read trstctl sees.
// It runs after the delivered evidence is durable and never fails it.
func (d *secretIntegrationOutboxDispatcher) observeSyncDelivery(ctx context.Context, tenantID, jobID string) {
	if d.observeMovedSecretDelivery == nil {
		return
	}
	job, err := d.store.GetSecretSyncJob(ctx, tenantID, jobID)
	if err != nil || job.Status != store.SecretSyncJobDelivered || job.SecretVersion <= 0 || job.SecretVersion > math.MaxInt32 {
		return
	}
	d.observeMovedSecretDelivery(ctx, tenantID, job.SecretName, int(job.SecretVersion), job.Target)
}

func (d *secretIntegrationOutboxDispatcher) appendAndProjectSecretSyncEvidenceLocked(ctx context.Context, eventID, tenantID, eventType string, payload any) error {
	oppositeID := ""
	jobID := ""
	switch eventType {
	case projections.EventSecretSyncDelivered:
		if expected, ok := payload.(projections.SecretSyncDelivered); ok {
			jobID = expected.ID
			oppositeID = store.SecretSyncFailedEventID(tenantID, expected.ID)
		}
	case projections.EventSecretSyncFailed:
		if expected, ok := payload.(projections.SecretSyncFailed); ok {
			jobID = expected.ID
			oppositeID = store.SecretSyncDeliveredEventID(tenantID, expected.ID)
		}
	}
	if oppositeID == "" {
		return errors.New("server: secret-sync terminal evidence payload is invalid")
	}
	if _, found, err := d.log.EventByID(ctx, oppositeID); err != nil {
		return err
	} else if found {
		return fmt.Errorf("%w: retained secret-sync history already contains the opposite terminal outcome", store.ErrIdempotencyConflict)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	candidate := events.Event{
		ID: eventID, Type: eventType, TenantID: tenantID,
		SchemaVersion: projections.SecretSyncEventSchemaVersion, Data: data,
	}
	if actor, ok := events.ActorFromContext(ctx); ok {
		candidate.Actor = &actor
	}
	canonical, found, err := d.log.EventByID(ctx, eventID)
	if err != nil {
		return err
	}
	if !found {
		authority, authorityErr := d.store.SecretSyncReceiverAuthority(ctx, tenantID, jobID)
		if authorityErr != nil {
			return authorityErr
		}
		authorized := false
		switch eventType {
		case projections.EventSecretSyncDelivered:
			authorized = authority.JobStatus == store.SecretSyncJobPending &&
				authority.EffectState == store.SecretSyncReceiverEffectPossible &&
				authority.ReceiverIOStarts > 0
		case projections.EventSecretSyncFailed:
			expected, ok := payload.(projections.SecretSyncFailed)
			authorized = ok && authority.JobStatus == store.SecretSyncJobPending &&
				((authority.EffectState == store.SecretSyncReceiverFailureAuthorized &&
					authority.ReceiverIOStarts >= 0 && authority.ReceiverIOStarts <= 1) ||
					authority.EffectState == store.SecretSyncReceiverFailureReconciled) &&
				authority.FailureDetail == expected.Error &&
				authority.FailureAttempts == expected.Attempts
		}
		if !authorized {
			return fmt.Errorf("%w: secret-sync terminal event lacks durable receiver-effect authority", store.ErrIdempotencyConflict)
		}
		canonical, err = d.log.Append(ctx, candidate)
		if err != nil {
			return err
		}
	}
	return d.validateAndProjectSecretSyncEvidence(ctx, canonical, tenantID, eventType, payload)
}

func (d *secretIntegrationOutboxDispatcher) validateAndProjectSecretSyncEvidence(ctx context.Context, canonical events.Event, tenantID, eventType string, payload any) error {
	var expectedActor *events.Actor
	if actor, ok := events.ActorFromContext(ctx); ok {
		expectedActor = &actor
	}
	eventID := ""
	expectedSchemaVersion := projections.SecretSyncEventSchemaVersion
	switch expected := payload.(type) {
	case projections.SecretSyncDelivered:
		eventID = store.SecretSyncDeliveredEventID(tenantID, expected.ID)
		if expected.TenantEpoch == "" {
			expectedSchemaVersion = events.DefaultSchemaVersion
		}
	case projections.SecretSyncFailed:
		eventID = store.SecretSyncFailedEventID(tenantID, expected.ID)
		if expected.TenantEpoch == "" {
			expectedSchemaVersion = events.DefaultSchemaVersion
		}
	}
	if canonical.ID != eventID || canonical.Type != eventType ||
		canonical.TenantID != tenantID || canonical.SchemaVersion != expectedSchemaVersion ||
		canonical.Time.IsZero() || !reflect.DeepEqual(canonical.Actor, expectedActor) {
		return fmt.Errorf("%w: canonical secret-sync evidence envelope differs", store.ErrIdempotencyConflict)
	}
	switch eventType {
	case projections.EventSecretSyncDelivered:
		expected, ok := payload.(projections.SecretSyncDelivered)
		if !ok {
			return errors.New("server: secret-sync delivered evidence has an invalid producer payload")
		}
		var retained projections.SecretSyncDelivered
		if err := json.Unmarshal(canonical.Data, &retained); err != nil ||
			retained.ID != expected.ID || retained.TenantEpoch != expected.TenantEpoch || retained.RemoteVersion != expected.RemoteVersion ||
			retained.Attempts < 1 || retained.Attempts > expected.Attempts {
			return fmt.Errorf("%w: canonical secret-sync delivered evidence differs", store.ErrIdempotencyConflict)
		}
	case projections.EventSecretSyncFailed:
		expected, ok := payload.(projections.SecretSyncFailed)
		if !ok {
			return errors.New("server: secret-sync failed evidence has an invalid producer payload")
		}
		var retained projections.SecretSyncFailed
		if err := json.Unmarshal(canonical.Data, &retained); err != nil ||
			retained.ID != expected.ID || retained.TenantEpoch != expected.TenantEpoch || retained.Error == "" ||
			expected.Error != "" && retained.Error != expected.Error ||
			retained.Attempts < 1 || retained.Attempts > expected.Attempts {
			return fmt.Errorf("%w: canonical secret-sync failed evidence differs", store.ErrIdempotencyConflict)
		}
	default:
		return fmt.Errorf("server: unsupported secret-sync evidence type %q", eventType)
	}
	if d.afterCanonicalAppend != nil {
		if err := d.afterCanonicalAppend(canonical); err != nil {
			return err
		}
	}
	return secretIntegrationProjector(d.store, d.log, d.tenantCrypto, d.kek).Apply(ctx, canonical)
}

func (d *secretIntegrationOutboxDispatcher) appendAndProjectID(ctx context.Context, eventID, tenantID, eventType string, payload any) error {
	if d.store == nil && d.log == nil {
		return nil // narrow embed/test compatibility; production wires both.
	}
	if d.store == nil || d.log == nil {
		return errors.New("server: secret integration delivery evidence requires store and event log")
	}
	if eventID == "" {
		return errors.New("server: dynamic-secret event identity is empty")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	candidate := events.Event{
		ID: eventID, Type: eventType, TenantID: tenantID,
		SchemaVersion: dynamicSecretEventSchemaVersion(eventType), Data: data,
	}
	if _, ok := payload.(projections.DynamicSecretLeaseIssuedV3); ok && eventType == projections.EventDynamicSecretLeaseIssued {
		candidate.SchemaVersion = projections.DynamicSecretHostedIssuedSchemaVersion
	}
	if actor, ok := events.ActorFromContext(ctx); ok {
		candidate.Actor = &actor
	}
	canonical, found, err := d.log.EventByID(ctx, eventID)
	if err != nil {
		return err
	}
	if !found {
		canonical, err = d.log.Append(ctx, candidate)
		if err != nil {
			return err
		}
	}
	if canonical.ID != candidate.ID || canonical.Type != candidate.Type ||
		canonical.TenantID != candidate.TenantID || canonical.SchemaVersion != candidate.SchemaVersion ||
		canonical.Time.IsZero() || !bytes.Equal(canonical.Data, candidate.Data) ||
		!reflect.DeepEqual(canonical.Actor, candidate.Actor) {
		return fmt.Errorf("%w: canonical secret-integration event envelope differs", store.ErrIdempotencyConflict)
	}
	if d.afterCanonicalAppend != nil {
		if err := d.afterCanonicalAppend(canonical); err != nil {
			return err
		}
	}
	return secretIntegrationProjector(d.store, d.log, d.tenantCrypto, d.kek).Apply(ctx, canonical)
}

// dynamicIssueDeliveryError tags a provider's error with the closed cause of
// where the target stopped. A target that does not trust its certificate, or
// refuses the provider's own sign-in, did so before any change was made: the
// delivery is proven to have had no effect, so it ends at once.
func dynamicIssueDeliveryError(err error) error {
	tagged := api.TagTargetCause(err)
	var classified interface{ SafeDeliveryClass() string }
	if errors.As(tagged, &classified) {
		switch classified.SafeDeliveryClass() {
		case store.StaticRotationClassUntrusted, store.StaticRotationClassRefusedSignIn:
			return orchestrator.DefiniteNoEffect(tagged)
		}
	}
	return tagged
}

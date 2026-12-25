// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

var (
	dynamicSecretLeaseNamespace     = uuid.MustParse("f4ca4708-7319-5c77-a50c-ad13185a86e8")
	dynamicSecretOperationNamespace = uuid.MustParse("c5cb64fd-788f-51c2-9ed2-4623d2bafee8")
)

const (
	dynamicSecretIssuePollInterval = 25 * time.Millisecond
	dynamicSecretIssueWaitLimit    = 30 * time.Second
)

type maximumTTLProvider interface {
	dynsecret.Provider
	MaximumTTL() time.Duration
}

// durableDynamicSecretLifecycle is the production lease implementation. Its
// relational state is rebuilt from immutable events, and revocation events
// project the outbox intent in the same PostgreSQL transaction as lease state.
type durableDynamicSecretLifecycle struct {
	tenantID  string
	store     *store.Store
	log       *events.Log
	kek       seal.KeyWrapper
	crypto    tenantseal.Access
	outbox    *orchestrator.Outbox
	wake      func()
	providers map[string]dynsecret.Provider

	// Test-only crash seam after a canonical event append and before projection.
	// Production leaves it nil.
	afterCanonicalAppend func(events.Event) error
}

func newDurableDynamicSecretLifecycle(tenantID string, providers []dynsecret.Provider, st *store.Store, log *events.Log, kek seal.KeyWrapper, outbox *orchestrator.Outbox, wake func(), tenantCrypto ...tenantseal.Access) (*durableDynamicSecretLifecycle, error) {
	if tenantID == "" || st == nil || log == nil || kek == nil || outbox == nil || wake == nil {
		return nil, errors.New("server: durable dynamic-secret lifecycle requires tenant, store, event log, KEK, outbox, and dispatcher wake")
	}
	registry := make(map[string]dynsecret.Provider, len(providers))
	for _, provider := range providers {
		if provider != nil && provider.Name() != "" {
			registry[provider.Name()] = provider
		}
	}
	if len(registry) == 0 {
		return nil, fmt.Errorf("server: durable dynamic-secret lifecycle has no tenant providers: %w", dynsecret.ErrNoProviders)
	}
	var access tenantseal.Access
	if len(tenantCrypto) > 0 {
		access = tenantCrypto[0]
	}
	return &durableDynamicSecretLifecycle{tenantID: tenantID, store: st, log: log, kek: kek, crypto: access, outbox: outbox, wake: wake, providers: registry}, nil
}

func (l *durableDynamicSecretLifecycle) Issue(ctx context.Context, providerID, role string, ttl time.Duration, idempotencyKey string) (dynsecret.Lease, []byte, error) {
	material := []byte(providerID + "\x00" + role + "\x00" + ttl.String())
	return l.issue(ctx, providerID, role, ttl, 0, idempotencyKey, "legacy:"+crypto.SHA256Hex(material))
}

// IssueBound persists the API's authenticated principal + canonical command
// digest on the lease itself. The idempotency response cache is retained for a
// bounded window, while an active provider credential may outlive that window;
// the lease binding prevents a later caller from reopening it after cache GC.
func (l *durableDynamicSecretLifecycle) IssueBound(ctx context.Context, providerID, role string, ttl time.Duration, idempotencyKey, requestBinding string) (dynsecret.Lease, []byte, error) {
	if requestBinding == "" {
		return dynsecret.Lease{}, nil, errors.New("dynsecret: authenticated request binding is required")
	}
	return l.issue(ctx, providerID, role, ttl, 0, idempotencyKey, requestBinding)
}

// IssueBoundNonRenewable gives a JIT grant one native credential deadline equal
// to its reviewed lease TTL. It uses the same event and outbox path as an ordinary
// lease, but a later lease renewal cannot extend the underlying credential.
func (l *durableDynamicSecretLifecycle) IssueBoundNonRenewable(ctx context.Context, providerID, role string, ttl time.Duration, idempotencyKey, requestBinding string) (dynsecret.Lease, []byte, error) {
	if requestBinding == "" {
		return dynsecret.Lease{}, nil, errors.New("dynsecret: authenticated request binding is required")
	}
	return l.issue(ctx, providerID, role, ttl, ttl, idempotencyKey, requestBinding)
}

func (l *durableDynamicSecretLifecycle) issue(ctx context.Context, providerID, role string, ttl, nativeTTL time.Duration, idempotencyKey, requestBinding string) (dynsecret.Lease, []byte, error) {
	return l.issueAt(ctx, providerID, role, ttl, nativeTTL, idempotencyKey, requestBinding, time.Time{})
}

// issueAt anchors a reviewed grant to the activation event. Ordinary leases
// use the clock at admission. Replays always keep the original issue event.
func (l *durableDynamicSecretLifecycle) issueAt(ctx context.Context, providerID, role string, ttl, nativeTTL time.Duration, idempotencyKey, requestBinding string, activatedAt time.Time) (dynsecret.Lease, []byte, error) {
	return l.issueWithPlan(ctx, providerID, role, ttl, nativeTTL, idempotencyKey, requestBinding, activatedAt, nil)
}

// IssueAWSHoneyToken binds placement to the same pending event that permits
// the worker to create a key, even if the caller never receives the result.
func (l *durableDynamicSecretLifecycle) IssueAWSHoneyToken(ctx context.Context, plan projections.AWSHoneyPlan, ttl time.Duration, key, binding string) (dynsecret.Lease, []byte, error) {
	if binding == "" {
		return dynsecret.Lease{}, nil, errors.New("dynsecret: an authenticated AWS placement is required")
	}
	return l.issueWithPlan(ctx, awsHoneyProviderPrefix+plan.AccountConfigID, "decoy", ttl, 0, key, binding, time.Time{}, &plan)
}

func (l *durableDynamicSecretLifecycle) issueWithPlan(ctx context.Context, providerID, role string, ttl, nativeTTL time.Duration, idempotencyKey, requestBinding string, activatedAt time.Time, plan *projections.AWSHoneyPlan) (dynsecret.Lease, []byte, error) {
	if !activatedAt.IsZero() && (requestBinding == "" || nativeTTL != ttl || !time.Now().Before(activatedAt.Add(ttl))) {
		return dynsecret.Lease{}, nil, errors.New("dynsecret: an active non-renewable grant and authenticated request binding are required")
	}
	if idempotencyKey == "" {
		return dynsecret.Lease{}, nil, errors.New("dynsecret: idempotency key is required")
	}
	if role == "" || ttl <= 0 {
		return dynsecret.Lease{}, nil, errors.New("dynsecret: role and positive TTL are required")
	}

	tenantEpoch, err := l.store.DynamicSecretTenantEpoch(ctx, l.tenantID)
	if err != nil {
		return dynsecret.Lease{}, nil, fmt.Errorf("dynsecret: resolve tenant lifecycle epoch: %w", err)
	}
	leaseID := "lease-" + uuid.NewSHA1(dynamicSecretLeaseNamespace, []byte(l.tenantID+"\x00"+idempotencyKey)).String()
	operationID := "issue:" + leaseID
	op, opErr := l.store.GetDynamicSecretOperationByIdempotencyKey(ctx, l.tenantID, idempotencyKey)
	operationFound := opErr == nil
	switch {
	case operationFound:
		if op.TenantEpoch != tenantEpoch || !dynamicSecretOperationMatches(op, operationID, idempotencyKey, requestBinding, "issue", leaseID) {
			return dynsecret.Lease{}, nil, dynamicSecretIdempotencyConflict()
		}
	case !store.IsNotFound(opErr):
		return dynsecret.Lease{}, nil, opErr
	}

	record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
	found := err == nil
	switch {
	case found:
		if record.TenantEpoch != tenantEpoch || record.IdempotencyKey != idempotencyKey || record.Provider != providerID || record.Role != role || record.RequestBinding != requestBinding {
			return dynsecret.Lease{}, nil, dynamicSecretIdempotencyConflict()
		}
		if record.State == store.DynamicSecretLeaseActive {
			// C0493: the replay of an issue is held to the same rule as its
			// first delivery.
			if err := dynamicLeaseDeliverable(record, time.Now()); err != nil {
				return dynsecret.Lease{}, nil, err
			}
			credential, err := l.openCredential(ctx, record)
			return dynamicLeaseFromStore(record), credential, err
		}
		if record.State == store.DynamicSecretLeaseRevoked {
			return dynamicLeaseFromStore(record), nil, fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, record.ID)
		}
		if record.State == store.DynamicSecretLeaseFailed || (operationFound && op.Status == store.DynamicSecretOperationFailed) {
			return dynsecret.Lease{}, nil, fmt.Errorf("dynsecret: prior issuance under this idempotency key failed; use a new key")
		}
	case !store.IsNotFound(err):
		return dynsecret.Lease{}, nil, err
	case operationFound:
		return dynsecret.Lease{}, nil, errors.New("dynsecret: durable issue command has no projected lease")
	}

	provider := l.providers[providerID]
	if provider == nil {
		return dynsecret.Lease{}, nil, fmt.Errorf("%w %q", dynsecret.ErrUnknownProvider, providerID)
	}
	if !found {
		maxTTL := ttl
		if bounded, ok := provider.(maximumTTLProvider); ok {
			maxTTL = bounded.MaximumTTL()
		}
		if maxTTL <= 0 || ttl > maxTTL || nativeTTL > maxTTL {
			return dynsecret.Lease{}, nil, fmt.Errorf("dynsecret: requested TTL %s exceeds provider maximum %s", ttl, maxTTL)
		}
		if nativeTTL == 0 {
			nativeTTL = maxTTL
		}
		if nativeTTL < ttl {
			return dynsecret.Lease{}, nil, errors.New("dynsecret: native credential TTL cannot be shorter than its initial lease")
		}
		// PostgreSQL timestamptz persists microseconds. Canonicalize the immutable
		// command before it enters the event log/outbox so its binding has one
		// representation across append, projection, restart, and worker delivery.
		now := activatedAt
		if now.IsZero() {
			now = time.Now()
		}
		now = now.UTC().Truncate(time.Microsecond)
		pending := projections.DynamicSecretLeasePending{
			AWSHoney:    plan,
			TenantEpoch: tenantEpoch, ID: leaseID, IdempotencyKey: idempotencyKey,
			RequestBinding: requestBinding, Provider: providerID, Role: role,
			ExpiresAt:     now.Add(ttl).Truncate(time.Microsecond),
			HardExpiresAt: now.Add(nativeTTL).Truncate(time.Microsecond),
		}
		if err := l.appendAndProjectIssueRequest(ctx, dynamicSecretEventID(l.tenantID, tenantEpoch, "issue-requested", leaseID), pending, now, ttl, nativeTTL); err != nil {
			return dynsecret.Lease{}, nil, err
		}
		op, err = l.store.GetDynamicSecretOperationByIdempotencyKey(ctx, l.tenantID, idempotencyKey)
		if err != nil {
			return dynsecret.Lease{}, nil, err
		}
		if op.TenantEpoch != tenantEpoch || !dynamicSecretOperationMatches(op, operationID, idempotencyKey, requestBinding, "issue", leaseID) {
			return dynsecret.Lease{}, nil, dynamicSecretIdempotencyConflict()
		}
		record, err = l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
		if err != nil {
			return dynsecret.Lease{}, nil, err
		}
	}

	// The request thread only signals the normal bounded dispatcher and polls this
	// exact tenant/lease projection. The dispatcher alone decides and records
	// the terminal issue outcome, including when the validity window elapsed.
	// The request never calls Dispatch or a provider itself (AN-6/AN-7).
	l.wake()
	lease, material, waitErr := l.waitForIssued(ctx, leaseID)
	if errors.Is(waitErr, context.DeadlineExceeded) {
		// Only this path knows the request has been durably accepted.
		return dynsecret.Lease{}, nil, &dynsecret.PendingLeaseError{LeaseID: leaseID, Cause: waitErr}
	}
	return lease, material, waitErr
}

// dynamicIssueFailure is a provider's definite failure to create a lease's
// credential: none exists. class is the closed delivery class the failure
// was recorded with, never text of the target.
type dynamicIssueFailure struct {
	message string
	class   string
}

func (e *dynamicIssueFailure) Error() string { return e.message }

func (l *durableDynamicSecretLifecycle) waitForIssued(ctx context.Context, leaseID string) (result dynsecret.Lease, material []byte, resultErr error) {
	waitCtx, cancel := context.WithTimeout(ctx, dynamicSecretIssueWaitLimit)
	defer cancel()
	// A canceled database operation can return its socket error before pgx wraps
	// the context cause. Preserve both, before our deferred cancel runs; unrelated
	// database failures must not acquire an invented cancellation.
	defer func() {
		if resultErr != nil && waitCtx.Err() != nil {
			resultErr = errors.Join(resultErr, waitCtx.Err())
		}
	}()
	ticker := time.NewTicker(dynamicSecretIssuePollInterval)
	defer ticker.Stop()

	for {
		record, err := l.store.GetDynamicSecretLease(waitCtx, l.tenantID, leaseID)
		if err != nil {
			return dynsecret.Lease{}, nil, err
		}
		switch record.State {
		case store.DynamicSecretLeaseActive:
			if err := dynamicLeaseDeliverable(record, time.Now()); err != nil {
				return dynsecret.Lease{}, nil, err
			}
			credential, openErr := l.openCredential(waitCtx, record)
			return dynamicLeaseFromStore(record), credential, openErr
		case store.DynamicSecretLeaseFailed:
			return dynsecret.Lease{}, nil, &dynamicIssueFailure{
				message: fmt.Sprintf("dynsecret: provider issuance failed: %s", record.LastError), class: record.LastError}
		case store.DynamicSecretLeaseRevoked:
			return dynamicLeaseFromStore(record), nil, fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, record.ID)
		case store.DynamicSecretLeasePending:
			outboxRecord, outboxErr := l.outbox.Get(waitCtx, l.tenantID, record.IssueOutboxID)
			if outboxErr != nil {
				return dynsecret.Lease{}, nil, fmt.Errorf("dynsecret: read issue outbox result: %w", outboxErr)
			}
			if outboxRecord.Status == "failed" {
				message := "provider credential creation exhausted its retry budget"
				if outboxRecord.LastError != "" {
					message = outboxRecord.LastError
				}
				return dynsecret.Lease{}, nil, &dynamicIssueFailure{message: "dynsecret: " + message, class: outboxRecord.LastError}
			}
		default:
			return dynsecret.Lease{}, nil, fmt.Errorf("dynsecret: unsupported projected lease state %q", record.State)
		}

		select {
		case <-waitCtx.Done():
			return dynsecret.Lease{}, nil, fmt.Errorf("dynsecret: provider issuance remains pending: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func (l *durableDynamicSecretLifecycle) openCredential(ctx context.Context, record store.DynamicSecretLease) ([]byte, error) {
	if len(record.SealedCredential) == 0 {
		return nil, errors.New("dynsecret: active lease has no sealed credential result")
	}
	value, err := openTenantValue(ctx, l.crypto, l.kek, l.tenantID, record.SealedCredential, dynamicSecretCredentialAAD(l.tenantID, record.ID, record.Provider))
	if err != nil {
		return nil, fmt.Errorf("dynsecret: open sealed credential result: %w", err)
	}
	return value, nil
}

func dynamicSecretCredentialAAD(tenantID, leaseID, provider string) []byte {
	return []byte(tenantID + "/dynamic-secret-lease/" + leaseID + "/" + provider)
}

func dynamicSecretPreparationAAD(tenantID, leaseID, provider string) []byte {
	return []byte(tenantID + "/dynamic-secret-lease-preparation/" + leaseID + "/" + provider)
}

// nativeExpiryRefresher is a provider whose lease credential expires in its
// backend and moves with the lease (A239-L2: an LDAP dynamic entry).
type nativeExpiryRefresher interface {
	RefreshLeaseCredential(ctx context.Context, backendRef string, ttl time.Duration) error
}

// refreshNativeExpiry moves a lease credential's expiry in its backend to
// until before the renewal is recorded; a refusal fails the renewal, so the
// lease never outlives what the backend keeps. A retried renewal refreshes
// again, which only sets the same expiry.
func (l *durableDynamicSecretLifecycle) refreshNativeExpiry(ctx context.Context, record store.DynamicSecretLease, until time.Time) error {
	refresher, ok := l.providers[record.Provider].(nativeExpiryRefresher)
	if !ok {
		return nil
	}
	if err := refresher.RefreshLeaseCredential(ctx, record.BackendRef, time.Until(until)); err != nil {
		return fmt.Errorf("dynsecret: move the lease's expiry in its backend: %w", err)
	}
	return nil
}

// extendActiveLease serializes the final renewal decision against expiry
// and manual revocation. An overdue login cannot be revived while the worker
// is starting up or waiting for the outbox. PostgreSQL has its own protocol.
func (l *durableDynamicSecretLifecycle) extendActiveLease(ctx context.Context, snapshot store.DynamicSecretLease, operationID string, next time.Time) error {
	return l.store.WithDynamicSecretRevocationPublication(ctx, l.tenantID, snapshot.ID, func(ctx context.Context) error {
		record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, snapshot.ID)
		if err != nil {
			return leaseStoreError(err, snapshot.ID)
		}
		if record.TenantEpoch != snapshot.TenantEpoch {
			return store.ErrDynamicSecretTenantEpochMismatch
		}
		if record.State != store.DynamicSecretLeaseActive || !time.Now().Before(record.ExpiresAt) {
			return dynsecret.ErrLeaseNotActive
		}
		if !record.ExpiresAt.Before(next) {
			return nil
		}
		if err := l.refreshNativeExpiry(ctx, record, next); err != nil {
			return err
		}
		return l.appendAndProjectID(ctx, dynamicSecretEventID(l.tenantID, record.TenantEpoch, "lease-renewed", operationID), projections.EventDynamicSecretLeaseRenewed, projections.DynamicSecretLeaseRenewed{
			TenantEpoch: record.TenantEpoch, OperationID: operationID, ID: record.ID, ExpiresAt: next,
		})
	})
}

func (l *durableDynamicSecretLifecycle) Renew(ctx context.Context, leaseID string, extend time.Duration) (dynsecret.Lease, error) {
	if extend <= 0 {
		return dynsecret.Lease{}, errors.New("dynsecret: positive renewal duration required")
	}
	record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
	if err != nil {
		return dynsecret.Lease{}, leaseStoreError(err, leaseID)
	}
	if record.State != store.DynamicSecretLeaseActive || !time.Now().Before(record.ExpiresAt) {
		return dynsecret.Lease{}, fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, leaseID)
	}
	next := record.ExpiresAt.Add(extend)
	if next.After(record.HardExpiresAt) {
		return dynsecret.Lease{}, fmt.Errorf("%w %s", dynsecret.ErrLeaseHardExpiry, record.HardExpiresAt.Format(time.RFC3339))
	}
	if l.postgresLease(record) {
		key := "legacy-pg-renew:" + leaseID + ":" + next.UTC().Format(time.RFC3339Nano)
		binding := crypto.SHA256Hex([]byte(key + "\x00" + record.ExpiresAt.UTC().Format(time.RFC3339Nano)))
		return l.renewBound(ctx, leaseID, extend, key, binding, record.ExpiresAt)
	}
	operationID := "legacy-renew:" + leaseID + ":" + next.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	if err := l.extendActiveLease(ctx, record, operationID, next); err != nil {
		return dynsecret.Lease{}, err
	}
	record.ExpiresAt = next
	return dynamicLeaseFromStore(record), nil
}

// RenewBound gives renewal its own durable authenticated command identity. The
// stored response freezes the expiry returned by the original call, so a replay
// after recorder GC does not accidentally return a later renewal's result.
func (l *durableDynamicSecretLifecycle) RenewBound(ctx context.Context, leaseID string, extend time.Duration, idempotencyKey, requestBinding string) (dynsecret.Lease, error) {
	return l.renewBound(ctx, leaseID, extend, idempotencyKey, requestBinding, time.Time{})
}

func (l *durableDynamicSecretLifecycle) renewBound(ctx context.Context, leaseID string, extend time.Duration, idempotencyKey, requestBinding string, expected time.Time) (dynsecret.Lease, error) {
	if extend <= 0 {
		return dynsecret.Lease{}, errors.New("dynsecret: positive renewal duration required")
	}
	if idempotencyKey == "" || requestBinding == "" || leaseID == "" {
		return dynsecret.Lease{}, errors.New("dynsecret: bound renewal requires lease, idempotency key, and authenticated request binding")
	}
	tenantEpoch, err := l.store.DynamicSecretTenantEpoch(ctx, l.tenantID)
	if err != nil {
		return dynsecret.Lease{}, fmt.Errorf("dynsecret: resolve tenant lifecycle epoch: %w", err)
	}
	operationID := dynamicSecretOperationID(l.tenantID, idempotencyKey)
	op, err := l.store.GetDynamicSecretOperationByIdempotencyKey(ctx, l.tenantID, idempotencyKey)
	if err == nil {
		if op.TenantEpoch != tenantEpoch || !dynamicSecretOperationMatches(op, operationID, idempotencyKey, requestBinding, "renew", leaseID) {
			return dynsecret.Lease{}, dynamicSecretIdempotencyConflict()
		}
		return l.resumeRenewal(ctx, op)
	}
	if !store.IsNotFound(err) {
		return dynsecret.Lease{}, err
	}

	record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
	if err != nil {
		return dynsecret.Lease{}, leaseStoreError(err, leaseID)
	}
	if err := api.CheckReviewedLease(ctx, dynamicLeaseFromStore(record)); err != nil {
		return dynsecret.Lease{}, err
	}

	if typed, ok := l.providers[record.Provider].(interface{ DynamicSecretProviderType() string }); ok &&
		(typed.DynamicSecretProviderType() == "kubernetes" || typed.DynamicSecretProviderType() == "aws-iam" || typed.DynamicSecretProviderType() == "aws-sts") {
		return dynsecret.Lease{}, errors.New("dynsecret: immutable provider credential renewal must rotate the credential")
	} else if ok && typed.DynamicSecretProviderType() == "totp" {
		return dynsecret.Lease{}, dynsecret.ErrLeaseNotRenewable
	} else if ok && typed.DynamicSecretProviderType() == "ssh-certificate" {
		return dynsecret.Lease{}, dynsecret.ErrCertificateNotExtendable
	} else if ok && (typed.DynamicSecretProviderType() == "oauth-client-credentials" || typed.DynamicSecretProviderType() == "github-app") {
		return dynsecret.Lease{}, dynsecret.ErrLeaseNotExtendable
	}
	if record.State != store.DynamicSecretLeaseActive {
		return dynsecret.Lease{}, fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, leaseID)
	}
	if record.TenantEpoch != tenantEpoch {
		return dynsecret.Lease{}, store.ErrDynamicSecretTenantEpochMismatch
	}
	if !time.Now().Before(record.ExpiresAt) {
		return dynsecret.Lease{}, dynsecret.ErrLeaseNotActive
	}
	next := record.ExpiresAt.Add(extend)
	if next.After(record.HardExpiresAt) {
		return dynsecret.Lease{}, fmt.Errorf("%w %s", dynsecret.ErrLeaseHardExpiry, record.HardExpiresAt.Format(time.RFC3339))
	}
	result := dynamicSecretOperationResponseFromLease(dynamicLeaseFromStore(record), dynsecret.LeaseActive, next)
	if l.postgresLease(record) {
		if !expected.IsZero() && !record.ExpiresAt.Equal(expected) {
			return dynsecret.Lease{}, dynsecret.ErrLeaseNotActive
		}
		result.ExpiresAt = next.UTC().Truncate(time.Microsecond)
		if !result.ExpiresAt.After(record.ExpiresAt) {
			return dynsecret.Lease{}, errors.New("dynsecret: PostgreSQL renewal must extend the lease by at least a microsecond")
		}
		result.PostgresRenewalFrom = &record.ExpiresAt
	}
	response, err := json.Marshal(result)
	if err != nil {
		return dynsecret.Lease{}, err
	}
	requested := projections.DynamicSecretOperationRequested{
		TenantEpoch: tenantEpoch, OperationID: operationID, IdempotencyKey: idempotencyKey, RequestBinding: requestBinding,
		Action: "renew", LeaseID: leaseID, Response: response,
	}
	if err := l.appendAndProjectID(ctx, dynamicSecretEventID(l.tenantID, tenantEpoch, "operation-requested", operationID), projections.EventDynamicSecretOperationRequested, requested); err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) {
			return dynsecret.Lease{}, dynamicSecretIdempotencyConflict()
		}
		return dynsecret.Lease{}, err
	}
	op, err = l.store.GetDynamicSecretOperationByIdempotencyKey(ctx, l.tenantID, idempotencyKey)
	if err != nil {
		return dynsecret.Lease{}, err
	}
	if op.TenantEpoch != tenantEpoch || !dynamicSecretOperationMatches(op, operationID, idempotencyKey, requestBinding, "renew", leaseID) {
		return dynsecret.Lease{}, dynamicSecretIdempotencyConflict()
	}
	return l.resumeRenewal(ctx, op)
}

// RotateBound renews an immutable Kubernetes TokenRequest or AWS STS session by
// issuing a replacement lease through the durable outbox and closing the old
// lease. Kubernetes deletes its bound Secret; AWS's old STS session remains
// usable until native expiry and its provider status stays pending meanwhile.
func (l *durableDynamicSecretLifecycle) RotateBound(ctx context.Context, leaseID string, extend time.Duration, idempotencyKey, requestBinding string) (dynsecret.Lease, []byte, error) {
	if leaseID == "" || idempotencyKey == "" || requestBinding == "" || extend <= 0 {
		return dynsecret.Lease{}, nil, errors.New("dynsecret: rotating renewal requires lease, positive extension, idempotency key, and authenticated binding")
	}
	record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
	if err != nil {
		return dynsecret.Lease{}, nil, leaseStoreError(err, leaseID)
	}
	if err := api.CheckReviewedLease(ctx, dynamicLeaseFromStore(record)); err != nil {
		return dynsecret.Lease{}, nil, err
	}

	provider := l.providers[record.Provider]
	typed, ok := provider.(interface{ DynamicSecretProviderType() string })
	providerType := ""
	if ok {
		providerType = typed.DynamicSecretProviderType()
	}
	if providerType != "kubernetes" && providerType != "aws-iam" && providerType != "aws-sts" {
		return dynsecret.Lease{}, nil, errors.New("dynsecret: rotating renewal requires an immutable provider credential")
	}
	identity := dynamicSecretOperationID(l.tenantID, idempotencyKey)
	issueKey := "rotate-issue:" + identity
	revokeKey := "rotate-revoke:" + identity
	rotationDomain := providerType
	issueBinding := crypto.SHA256Hex([]byte(requestBinding + "\x00" + rotationDomain + "-rotation-issue"))
	revokeBinding := crypto.SHA256Hex([]byte(requestBinding + "\x00" + rotationDomain + "-rotation-revoke"))
	_, childErr := l.store.GetDynamicSecretOperationByIdempotencyKey(ctx, l.tenantID, issueKey)
	if childErr != nil && !store.IsNotFound(childErr) {
		return dynsecret.Lease{}, nil, childErr
	}
	if store.IsNotFound(childErr) && (record.State != store.DynamicSecretLeaseActive || !time.Now().Before(record.ExpiresAt)) {
		return dynsecret.Lease{}, nil, fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, leaseID)
	}
	next := record.ExpiresAt.Add(extend)
	if next.After(record.HardExpiresAt) {
		return dynsecret.Lease{}, nil, dynsecret.ErrLeaseHardExpiry
	}
	ttl := time.Until(next)
	if store.IsNotFound(childErr) {
		if providerType == "kubernetes" && ttl < 10*time.Minute {
			return dynsecret.Lease{}, nil, dynsecret.ErrLeaseMinimumTTL
		}
		if providerType != "kubernetes" && ttl < 15*time.Minute {
			return dynsecret.Lease{}, nil, dynsecret.ErrAWSSTSMinimumTTL
		}
	}
	if childErr == nil && ttl <= 0 {
		// IssueBound recovers the immutable child command by its key and binding;
		// it still requires a positive argument before consulting that record.
		ttl = 15 * time.Minute
	}
	replacement, credential, err := l.IssueBound(ctx, record.Provider, record.Role, ttl, issueKey, issueBinding)
	if err != nil {
		return dynsecret.Lease{}, nil, err
	}
	if !time.Now().Before(replacement.ExpiresAt) {
		secret.Wipe(credential)
		return dynsecret.Lease{}, nil, fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, replacement.ID)
	}
	if _, err := l.RevokeBound(ctx, leaseID, revokeKey, revokeBinding); err != nil {
		secret.Wipe(credential)
		return dynsecret.Lease{}, nil, err
	}
	if providerType != "kubernetes" {
		// STS cannot revoke a single issued session. The predecessor's
		// provider status remains pending until its native expiration;
		// waiting for completed here would strand a valid replacement.
		return replacement, credential, nil
	}
	// Do not report renewal complete while the predecessor token is still
	// accepted by the API server. A timed-out call remains idempotently retryable.
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		old, readErr := l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
		if readErr != nil {
			secret.Wipe(credential)
			return dynsecret.Lease{}, nil, readErr
		}
		if old.RevocationStatus == store.DynamicSecretRevocationCompleted {
			return replacement, credential, nil
		}
		select {
		case <-ctx.Done():
			secret.Wipe(credential)
			return dynsecret.Lease{}, nil, ctx.Err()
		case <-deadline.C:
			secret.Wipe(credential)
			return dynsecret.Lease{}, nil, context.DeadlineExceeded
		case <-tick.C:
		}
	}
}

func (l *durableDynamicSecretLifecycle) resumeRenewal(ctx context.Context, op store.DynamicSecretOperation) (dynsecret.Lease, error) {
	response, err := decodeDynamicSecretOperationResponse(op.Response, l.tenantID)
	if err != nil {
		return dynsecret.Lease{}, err
	}
	switch op.Status {
	case store.DynamicSecretOperationCompleted:
		return response, nil
	case store.DynamicSecretOperationFailed:
		return dynsecret.Lease{}, dynsecret.ErrRenewalUnconfirmed
	case store.DynamicSecretOperationPending:
	default:
		return dynsecret.Lease{}, fmt.Errorf("dynsecret: unsupported renewal operation state %q", op.Status)
	}
	record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, op.LeaseID)
	if err != nil {
		return dynsecret.Lease{}, leaseStoreError(err, op.LeaseID)
	}
	if record.State != store.DynamicSecretLeaseActive {
		return dynsecret.Lease{}, fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, op.LeaseID)
	}
	if record.TenantEpoch != op.TenantEpoch {
		return dynsecret.Lease{}, store.ErrDynamicSecretTenantEpochMismatch
	}
	if response.ExpiresAt.After(record.HardExpiresAt) {
		return dynsecret.Lease{}, errors.New("dynsecret: durable renewal result exceeds provider hard expiry")
	}
	var grant dynamicSecretOperationResponse
	if err := json.Unmarshal(op.Response, &grant); err != nil {
		return dynsecret.Lease{}, err
	}
	if grant.PostgresRenewalFrom != nil {
		return l.waitForPostgresRenewal(ctx, op, response)
	}
	if l.postgresLease(record) {
		return dynsecret.Lease{}, dynsecret.ErrRenewalUnconfirmed
	}
	if record.ExpiresAt.Before(response.ExpiresAt) {
		if err := l.extendActiveLease(ctx, record, op.OperationID, response.ExpiresAt); err != nil {
			return dynsecret.Lease{}, err
		}
	}
	if err := l.completeDynamicSecretOperation(ctx, op); err != nil {
		return dynsecret.Lease{}, err
	}
	return response, nil
}

func (l *durableDynamicSecretLifecycle) Revoke(ctx context.Context, leaseID string) error {
	_, err := l.revokeLease(ctx, leaseID, "", time.Time{})
	return err
}

func (l *durableDynamicSecretLifecycle) revokeLease(ctx context.Context, leaseID, epoch string, dueBy time.Time) (bool, error) {
	selected := false
	err := l.store.WithDynamicSecretRevocationPublication(ctx, l.tenantID, leaseID, func(ctx context.Context) error {
		record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
		if err != nil {
			return leaseStoreError(err, leaseID)
		}
		if record.State == store.DynamicSecretLeaseRevoked {
			return nil
		}
		if record.State != store.DynamicSecretLeaseActive {
			return fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, leaseID)
		}
		// A sweep's snapshot can predate a renewal or tenant recreation.
		// Explicit revocation does not depend on the expiry deadline.
		if !dueBy.IsZero() && (epoch != record.TenantEpoch || record.ExpiresAt.After(dueBy)) {
			return nil
		}
		selected = true
		operationID := "legacy-revoke:" + record.ID
		if found, err := l.recoverDynamicSecretRevocation(ctx, record, operationID); err != nil || found {
			return err
		}
		return l.publishDynamicSecretRevocationIntent(ctx, record, dynamicSecretEventID(l.tenantID, record.TenantEpoch, "lease-revocation-requested", operationID),
			projections.EventDynamicSecretLeaseRevocationRequested, dynamicSecretRevocationRequest(record, operationID))
	})
	return selected && err == nil, err
}

// RevokeBound persists the caller and full canonical revoke command before the
// lease becomes unusable. Its public result is replayable even after the generic
// HTTP recorder and delivered outbox row have been collected.
func (l *durableDynamicSecretLifecycle) RevokeBound(ctx context.Context, leaseID, idempotencyKey, requestBinding string) (dynsecret.Lease, error) {
	if leaseID == "" || idempotencyKey == "" || requestBinding == "" {
		return dynsecret.Lease{}, errors.New("dynsecret: bound revocation requires lease, idempotency key, and authenticated request binding")
	}
	tenantEpoch, err := l.store.DynamicSecretTenantEpoch(ctx, l.tenantID)
	if err != nil {
		return dynsecret.Lease{}, fmt.Errorf("dynsecret: resolve tenant lifecycle epoch: %w", err)
	}
	operationID := dynamicSecretOperationID(l.tenantID, idempotencyKey)
	op, err := l.store.GetDynamicSecretOperationByIdempotencyKey(ctx, l.tenantID, idempotencyKey)
	if err == nil {
		if op.TenantEpoch != tenantEpoch || !dynamicSecretOperationMatches(op, operationID, idempotencyKey, requestBinding, "revoke", leaseID) {
			return dynsecret.Lease{}, dynamicSecretIdempotencyConflict()
		}
		return l.resumeRevocation(ctx, op)
	}
	if !store.IsNotFound(err) {
		return dynsecret.Lease{}, err
	}
	record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
	if err != nil {
		return dynsecret.Lease{}, leaseStoreError(err, leaseID)
	}
	if err := api.CheckReviewedLease(ctx, dynamicLeaseFromStore(record)); err != nil {
		return dynsecret.Lease{}, err
	}

	if record.State != store.DynamicSecretLeaseActive && record.State != store.DynamicSecretLeaseRevoked {
		return dynsecret.Lease{}, fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, leaseID)
	}
	if record.TenantEpoch != tenantEpoch {
		return dynsecret.Lease{}, store.ErrDynamicSecretTenantEpochMismatch
	}
	receipt := dynamicLeaseFromStore(record)
	if record.State == store.DynamicSecretLeaseRevoked && record.RevocationStatus == store.DynamicSecretRevocationFailed {
		// This fresh command acknowledges a queued retry. Preserve the original
		// revoked_at, but do not replay the predecessor's terminal failure as the
		// new request's result or claim provider completion early.
		receipt.RevocationStatus = string(store.DynamicSecretRevocationPending)
		receipt.RevocationCompletedAt = nil
	}
	response, err := json.Marshal(dynamicSecretOperationResponseFromLease(receipt, dynsecret.LeaseRevoked, record.ExpiresAt))
	if err != nil {
		return dynsecret.Lease{}, err
	}
	requested := projections.DynamicSecretOperationRequested{
		TenantEpoch: tenantEpoch, OperationID: operationID, IdempotencyKey: idempotencyKey, RequestBinding: requestBinding,
		Action: "revoke", LeaseID: leaseID, Response: response,
	}
	if err := l.appendAndProjectID(ctx, dynamicSecretEventID(l.tenantID, tenantEpoch, "operation-requested", operationID), projections.EventDynamicSecretOperationRequested, requested); err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) {
			return dynsecret.Lease{}, dynamicSecretIdempotencyConflict()
		}
		return dynsecret.Lease{}, err
	}
	op, err = l.store.GetDynamicSecretOperationByIdempotencyKey(ctx, l.tenantID, idempotencyKey)
	if err != nil {
		return dynsecret.Lease{}, err
	}
	if op.TenantEpoch != tenantEpoch || !dynamicSecretOperationMatches(op, operationID, idempotencyKey, requestBinding, "revoke", leaseID) {
		return dynsecret.Lease{}, dynamicSecretIdempotencyConflict()
	}
	return l.resumeRevocation(ctx, op)
}

func (l *durableDynamicSecretLifecycle) resumeRevocation(ctx context.Context, op store.DynamicSecretOperation) (dynsecret.Lease, error) {
	response, err := decodeDynamicSecretOperationResponse(op.Response, l.tenantID)
	if err != nil {
		return dynsecret.Lease{}, err
	}
	switch op.Status {
	case store.DynamicSecretOperationCompleted:
		return response, nil
	case store.DynamicSecretOperationFailed:
		return dynsecret.Lease{}, fmt.Errorf("dynsecret: prior revocation failed: %s", op.LastError)
	case store.DynamicSecretOperationPending:
	default:
		return dynsecret.Lease{}, fmt.Errorf("dynsecret: unsupported revoke operation state %q", op.Status)
	}
	if err := l.store.WithDynamicSecretRevocationPublication(ctx, l.tenantID, op.LeaseID, func(ctx context.Context) error {
		return l.resumePendingRevocation(ctx, op)
	}); err != nil {
		return dynsecret.Lease{}, err
	}
	l.wake()
	if err := l.completeDynamicSecretOperation(ctx, op); err != nil {
		return dynsecret.Lease{}, err
	}
	return response, nil
}

func (l *durableDynamicSecretLifecycle) resumePendingRevocation(ctx context.Context, op store.DynamicSecretOperation) error {
	record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, op.LeaseID)
	if err != nil {
		return leaseStoreError(err, op.LeaseID)
	}
	if record.TenantEpoch != op.TenantEpoch {
		return store.ErrDynamicSecretTenantEpochMismatch
	}
	if found, err := l.recoverDynamicSecretRevocation(ctx, record, op.OperationID); err != nil {
		return err
	} else if found {
		return nil
	}
	switch record.State {
	case store.DynamicSecretLeaseActive:
		if err := l.publishDynamicSecretRevocationIntent(ctx, record, dynamicSecretEventID(l.tenantID, op.TenantEpoch, "lease-revocation-requested", op.OperationID),
			projections.EventDynamicSecretLeaseRevocationRequested, dynamicSecretRevocationRequest(record, op.OperationID)); err != nil {
			return err
		}
	case store.DynamicSecretLeaseRevoked:
		// A crash after projecting the outbox intent lands here. Do not enqueue or
		// call the provider again unless an operator supplied a fresh bound
		// command for the exact failed predecessor. The retry has its own immutable
		// event and outbox row; an exact Idempotency-Key replay only reads it.
		switch record.RevocationStatus {
		case store.DynamicSecretRevocationFailed:
			predecessor, err := l.failedRevocationPredecessor(ctx, record)
			if err != nil {
				return err
			}
			if err := l.publishDynamicSecretRevocationIntent(ctx, record, dynamicSecretEventID(l.tenantID, op.TenantEpoch, "lease-revocation-retry-requested", op.OperationID),
				projections.EventDynamicSecretLeaseRevocationRetryRequested, projections.DynamicSecretLeaseRevocationRetryRequestedV3{
					DynamicSecretLeaseRevocationRequestedV3: dynamicSecretRevocationRequest(record, op.OperationID),
					PreviousAttempt:                         predecessor,
				}); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("%w %q", dynsecret.ErrLeaseNotActive, op.LeaseID)
	}
	return nil
}

func (l *durableDynamicSecretLifecycle) GetLease(leaseID string) (dynsecret.Lease, error) {
	return l.GetLeaseContext(context.Background(), leaseID)
}

func (l *durableDynamicSecretLifecycle) GetLeaseContext(ctx context.Context, leaseID string) (dynsecret.Lease, error) {
	record, err := l.store.GetDynamicSecretLease(ctx, l.tenantID, leaseID)
	if err != nil {
		return dynsecret.Lease{}, leaseStoreError(err, leaseID)
	}
	return dynamicLeaseFromStore(record), nil
}

func (l *durableDynamicSecretLifecycle) NextLeaseDeadline(ctx context.Context) (time.Time, error) {
	return l.store.NextDynamicSecretLeaseExpiry(ctx, l.tenantID)
}

func (l *durableDynamicSecretLifecycle) ExpireDue(ctx context.Context, now time.Time) (int, error) {
	records, err := l.store.ListDueDynamicSecretLeases(ctx, l.tenantID, now, 256)
	if err != nil {
		return 0, err
	}
	expired := 0
	var firstErr error
	for _, record := range records {
		if ctx.Err() != nil {
			return expired, ctx.Err()
		}
		published, err := l.revokeLease(ctx, record.ID, record.TenantEpoch, now)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if published {
			expired++
			l.wake()
		}
	}
	return expired, firstErr
}

// Revocation delivery is owned by the process-wide PostgreSQL outbox worker.
func (l *durableDynamicSecretLifecycle) RunRevocations(context.Context) (int, error) { return 0, nil }

// appendAndProjectIssueRequest recovers the canonical timing window for an issue
// command. ExpiresAt is derived from the request clock, so a retry after an
// append/projection crash cannot rebuild byte-identical JSON. The retained event
// is accepted only when its full envelope, authenticated command fields, and both
// requested/provider TTL relationships are exact.
func (l *durableDynamicSecretLifecycle) appendAndProjectIssueRequest(ctx context.Context, eventID string, pending projections.DynamicSecretLeasePending, requestedAt time.Time, requestedTTL, maximumTTL time.Duration) error {
	data, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	candidate := events.Event{
		ID: eventID, Type: projections.EventDynamicSecretLeasePending, TenantID: l.tenantID,
		Time:          requestedAt.UTC().Truncate(time.Microsecond),
		SchemaVersion: projections.DynamicSecretEventSchemaVersion, Data: data,
	}
	if pending.AWSHoney != nil {
		candidate.SchemaVersion = projections.DynamicSecretAWSHoneyPendingSchemaVersion
		if err := pending.ValidateAWSHoneyPlan(candidate.SchemaVersion); err != nil {
			return err
		}
	}
	if actor, ok := events.ActorFromContext(ctx); ok {
		candidate.Actor = &actor
	}
	canonical, found, err := l.log.EventByID(ctx, eventID)
	if err != nil {
		return err
	}
	if !found {
		canonical, err = l.log.Append(ctx, candidate)
		if errors.Is(err, events.ErrConflictingEventIdentity) {
			// A concurrent call with the same Idempotency-Key can publish its
			// canonical timing first. Read that immutable result and verify the
			// whole authenticated command below before using it.
			var retained bool
			canonical, retained, err = l.log.EventByID(ctx, eventID)
			if err == nil && !retained {
				return events.ErrConflictingEventIdentity
			}
		}
		if err != nil {
			return err
		}
	}
	if canonical.ID != candidate.ID || canonical.Type != candidate.Type ||
		canonical.TenantID != candidate.TenantID || canonical.SchemaVersion != candidate.SchemaVersion ||
		canonical.Time.IsZero() || !reflect.DeepEqual(canonical.Actor, candidate.Actor) {
		return fmt.Errorf("%w: canonical dynamic-secret issue event envelope differs", store.ErrIdempotencyConflict)
	}
	var retained projections.DynamicSecretLeasePending
	if err := json.Unmarshal(canonical.Data, &retained); err != nil {
		return fmt.Errorf("%w: canonical dynamic-secret issue payload is invalid", store.ErrIdempotencyConflict)
	}
	if retained.TenantEpoch != pending.TenantEpoch || retained.ID != pending.ID ||
		canonical.ID != dynamicSecretEventID(l.tenantID, pending.TenantEpoch, "issue-requested", pending.ID) ||
		retained.IdempotencyKey != pending.IdempotencyKey ||
		retained.RequestBinding != pending.RequestBinding || retained.Provider != pending.Provider ||
		retained.Role != pending.Role || !reflect.DeepEqual(retained.AWSHoney, pending.AWSHoney) ||
		!retained.ExpiresAt.Equal(canonical.Time.Add(requestedTTL).Truncate(time.Microsecond)) ||
		!retained.HardExpiresAt.Equal(canonical.Time.Add(maximumTTL).Truncate(time.Microsecond)) {
		return fmt.Errorf("%w: canonical dynamic-secret issue command differs", store.ErrIdempotencyConflict)
	}
	if l.afterCanonicalAppend != nil {
		if err := l.afterCanonicalAppend(canonical); err != nil {
			return err
		}
	}
	return secretIntegrationProjector(l.store, l.log, l.crypto, l.kek).Apply(ctx, canonical)
}

func (l *durableDynamicSecretLifecycle) appendAndProjectID(ctx context.Context, eventID, eventType string, payload any, position ...events.AppendSubjectPosition) error {
	if eventID == "" {
		return errors.New("server: dynamic-secret event identity is empty")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	candidate := events.Event{
		ID: eventID, Type: eventType, TenantID: l.tenantID,
		SchemaVersion: dynamicSecretEventSchemaVersion(eventType), Data: data,
	}
	if actor, ok := events.ActorFromContext(ctx); ok {
		candidate.Actor = &actor
	}
	canonical, found, err := l.log.EventByID(ctx, eventID)
	if err != nil {
		return err
	}
	if !found {
		if len(position) == 1 {
			canonical, err = l.log.AppendAtSubjectPosition(ctx, candidate, position[0])
		} else {
			canonical, err = l.log.Append(ctx, candidate)
		}
		if errors.Is(err, events.ErrConflictingEventIdentity) {
			var retained bool
			canonical, retained, err = l.log.EventByID(ctx, eventID)
			if err == nil && !retained {
				return events.ErrConflictingEventIdentity
			}
		}
		if err != nil {
			return err
		}
	}
	if canonical.ID != candidate.ID || canonical.Type != candidate.Type ||
		canonical.TenantID != candidate.TenantID || canonical.SchemaVersion != candidate.SchemaVersion ||
		canonical.Time.IsZero() || !bytes.Equal(canonical.Data, candidate.Data) ||
		!reflect.DeepEqual(canonical.Actor, candidate.Actor) {
		return fmt.Errorf("%w: canonical dynamic-secret event envelope differs", store.ErrIdempotencyConflict)
	}
	if l.afterCanonicalAppend != nil {
		if err := l.afterCanonicalAppend(canonical); err != nil {
			return err
		}
	}
	return secretIntegrationProjector(l.store, l.log, l.crypto, l.kek).Apply(ctx, canonical)
}

type dynamicSecretOperationResponse struct {
	PostgresRenewalFrom   *time.Time           `json:"postgres_renewal_from,omitempty"`
	LeaseID               string               `json:"lease_id"`
	Provider              string               `json:"provider"`
	Role                  string               `json:"role"`
	State                 dynsecret.LeaseState `json:"state"`
	IssuedAt              time.Time            `json:"issued_at"`
	ExpiresAt             time.Time            `json:"expires_at"`
	HardExpiresAt         *time.Time           `json:"hard_expires_at,omitempty"`
	RevocationStatus      string               `json:"revocation_status,omitempty"`
	RevokedAt             *time.Time           `json:"revoked_at,omitempty"`
	RevocationCompletedAt *time.Time           `json:"revocation_completed_at,omitempty"`
}

func dynamicSecretOperationResponseFromLease(lease dynsecret.Lease, state dynsecret.LeaseState, expiresAt time.Time) dynamicSecretOperationResponse {
	var hardExpiresAt *time.Time
	if !lease.HardExpiresAt.IsZero() {
		hardExpiresAt = &lease.HardExpiresAt
	}
	// The immutable revoke receipt acknowledges the queued request. A later
	// metadata GET confirms completion; replay must never invent that proof.
	if state == dynsecret.LeaseRevoked && lease.State != dynsecret.LeaseRevoked {
		lease.RevocationStatus = string(store.DynamicSecretRevocationPending)
		lease.RevokedAt = nil
		lease.RevocationCompletedAt = nil
	}
	return dynamicSecretOperationResponse{
		LeaseID: lease.ID, Provider: lease.Provider, Role: lease.Role,
		State: state, IssuedAt: lease.IssuedAt, ExpiresAt: expiresAt,
		HardExpiresAt: hardExpiresAt, RevocationStatus: lease.RevocationStatus,
		RevokedAt: lease.RevokedAt, RevocationCompletedAt: lease.RevocationCompletedAt,
	}
}

func decodeDynamicSecretOperationResponse(raw []byte, tenantID string) (dynsecret.Lease, error) {
	var response dynamicSecretOperationResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return dynsecret.Lease{}, fmt.Errorf("dynsecret: decode durable operation response: %w", err)
	}
	if response.LeaseID == "" || response.Provider == "" || response.Role == "" || response.IssuedAt.IsZero() || response.ExpiresAt.IsZero() || (response.State != dynsecret.LeaseActive && response.State != dynsecret.LeaseRevoked) {
		return dynsecret.Lease{}, errors.New("dynsecret: durable operation response is incomplete")
	}
	lease := dynsecret.Lease{
		ID: response.LeaseID, TenantID: tenantID, Provider: response.Provider,
		Role: response.Role, State: response.State, IssuedAt: response.IssuedAt,
		ExpiresAt:        response.ExpiresAt,
		RevocationStatus: response.RevocationStatus,
		RevokedAt:        response.RevokedAt, RevocationCompletedAt: response.RevocationCompletedAt,
	}
	if response.HardExpiresAt != nil {
		lease.HardExpiresAt = *response.HardExpiresAt
	}
	return lease, nil
}

func dynamicSecretOperationID(tenantID, idempotencyKey string) string {
	return "dynsecret-op-" + uuid.NewSHA1(dynamicSecretOperationNamespace, []byte(tenantID+"\x00"+idempotencyKey)).String()
}

func dynamicSecretEventID(tenantID, tenantEpoch, purpose, operationID string) string {
	return store.DynamicSecretEventID(tenantID, tenantEpoch, purpose, operationID)
}

func dynamicSecretEventSchemaVersion(eventType string) int {
	switch eventType {
	case projections.EventDynamicSecretLeaseRevocationRequested, projections.EventDynamicSecretLeaseRevocationRetryRequested:
		return projections.DynamicSecretRevocationReferenceSchemaVersion
	case projections.EventPAMSessionTargetCleanup:
		return 1
	}
	return projections.DynamicSecretEventSchemaVersion
}

func dynamicSecretOperationMatches(op store.DynamicSecretOperation, operationID, idempotencyKey, requestBinding, action, leaseID string) bool {
	return op.OperationID == operationID && op.IdempotencyKey == idempotencyKey &&
		op.Action == action && op.LeaseID == leaseID &&
		crypto.ConstantTimeEqual([]byte(op.RequestBinding), []byte(requestBinding))
}

func dynamicSecretIdempotencyConflict() error {
	return fmt.Errorf("%w: dynsecret: idempotency key was already used for a different authenticated command", store.ErrIdempotencyConflict)
}

func (l *durableDynamicSecretLifecycle) completeDynamicSecretOperation(ctx context.Context, op store.DynamicSecretOperation) error {
	return l.appendAndProjectID(ctx, dynamicSecretEventID(l.tenantID, op.TenantEpoch, "operation-completed", op.OperationID), projections.EventDynamicSecretOperationCompleted, projections.DynamicSecretOperationCompleted{
		TenantEpoch: op.TenantEpoch, OperationID: op.OperationID, RequestBinding: op.RequestBinding,
		Action: op.Action, LeaseID: op.LeaseID,
	})
}

func dynamicLeaseFromStore(record store.DynamicSecretLease) dynsecret.Lease {
	return dynsecret.Lease{
		ID: record.ID, TenantID: record.TenantID, Provider: record.Provider, Role: record.Role,
		BackendRef: record.BackendRef, State: dynsecret.LeaseState(record.State),
		IssuedAt: record.IssuedAt, ExpiresAt: record.ExpiresAt,
		HardExpiresAt: record.HardExpiresAt, RevocationStatus: string(record.RevocationStatus),
		RevokedAt: record.RevokedAt, RevocationCompletedAt: record.RevocationCompletedAt,
		RevocationMethod: record.RevocationMethod, RequestedBy: record.RequestedBy,
	}
}

func leaseStoreError(err error, leaseID string) error {
	if store.IsNotFound(err) {
		return fmt.Errorf("%w %q", dynsecret.ErrLeaseNotFound, leaseID)
	}
	return err
}

// dynamicLeaseDeliverable refuses a lease whose deadline has passed. A slow
// provider can finish after the requested deadline, and the expiry worker
// revokes on its own schedule: the backend reference stays in the read model
// for that worker, but an expired credential is never revealed to an API
// caller or an idempotent replay.
func dynamicLeaseDeliverable(record store.DynamicSecretLease, now time.Time) error {
	if !now.Before(record.ExpiresAt) {
		return errors.New("dynsecret: issued credential expired before delivery; wait for provider revocation and issue a new lease")
	}
	return nil
}

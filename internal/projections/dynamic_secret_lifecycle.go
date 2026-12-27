// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// dynamicSecretRetainedEvent is what the classifier keeps of an event it has
// accepted: who it was, when, and a digest of its envelope without the event
// ID. The payload (sealed preparations and credentials) is not kept (N0257).
type dynamicSecretRetainedEvent struct {
	ID      string
	Type    string
	Time    time.Time
	content string
	// attempt is the retry attempt a revocation failure reports, or the
	// operation a retry request starts.
	attempt string
}

func retainDynamicSecretEvent(event events.Event) dynamicSecretRetainedEvent {
	return dynamicSecretRetainedEvent{ID: event.ID, Type: event.Type, Time: event.Time, content: lifecycleContentDigest(event)}
}

// sameContent is sameDynamicSecretLifecycleEnvelope with ignoreIdentity for
// an event the classifier kept: a byte-exact duplicate, whatever its event ID.
func (r dynamicSecretRetainedEvent) sameContent(event events.Event) bool {
	return r.content == lifecycleContentDigest(event)
}

type dynamicSecretLifecycleLease struct {
	source              dynamicSecretRetainedEvent
	epoch               string
	idempotencyKey      string
	requestBinding      string
	provider            string
	role                string
	expiresAt           time.Time
	hardExpiresAt       time.Time
	backendRef          string
	prepared            *dynamicSecretRetainedEvent
	issued              *dynamicSecretRetainedEvent
	issuanceFailed      *dynamicSecretRetainedEvent
	revocationRequested *dynamicSecretRetainedEvent
	revocationCompleted *dynamicSecretRetainedEvent
	revocationFailed    *dynamicSecretRetainedEvent
	retryRequested      *dynamicSecretRetainedEvent
	retryOutcome        *dynamicSecretRetainedEvent
	sequences           map[uint64]struct{}
}

type dynamicSecretLifecycleOperation struct {
	source         dynamicSecretRetainedEvent
	epoch          string
	requestBinding string
	action         string
	leaseID        string
	completed      *dynamicSecretRetainedEvent
	sequences      map[uint64]struct{}
}

type dynamicSecretTenantLifecycle struct {
	registered bool
	offboarded bool
	leases     map[string]*dynamicSecretLifecycleLease
	operations map[string]*dynamicSecretLifecycleOperation
}

// dynamicSecretLifecycleAuthority classifies retained v1 history against tenant
// offboards before any rebuild, catch-up, snapshot tail, or live tail applies it.
// V2 is self-fencing through tenant_epoch. V1 has no epoch, so the classifier
// remembers public lease/operation IDs erased by an offboard and treats any later
// duplicate as inert even when it was physically appended after re-registration.
type dynamicSecretLifecycleAuthority struct {
	head                 uint64
	quarantinePlan       *retainedLifecycleQuarantinePlan
	classifier           *retainedLifecycleClassifier
	skipSequences        map[uint64]struct{}
	lifecycles           map[string]dynamicSecretTenantLifecycle
	erasedLeaseIDs       map[string]struct{}
	erasedLeaseEpochs    map[string]struct{}
	erasedOperationIDs   map[string]struct{}
	erasedOperationEpoch map[string]struct{}
	// seenByIdentity keeps a digest of each retained envelope, not the
	// event: a duplicate ID is compared by digest, so heap does not hold
	// every event's Data (N0257).
	// It is held per tenant so an offboard can drop the tenant's digests: every
	// transition of an erased lifecycle is skipped by the erased maps anyway
	// (N0257).
	seenByIdentity map[string]map[string]string
}

func newDynamicSecretLifecycleAuthority() *dynamicSecretLifecycleAuthority {
	return &dynamicSecretLifecycleAuthority{
		skipSequences:        map[uint64]struct{}{},
		lifecycles:           map[string]dynamicSecretTenantLifecycle{},
		erasedLeaseIDs:       map[string]struct{}{},
		erasedLeaseEpochs:    map[string]struct{}{},
		erasedOperationIDs:   map[string]struct{}{},
		erasedOperationEpoch: map[string]struct{}{},
		seenByIdentity:       map[string]map[string]string{},
	}
}

func classifyDynamicSecretLifecycle(ctx context.Context, log *events.Log, quarantine ...*tenantPoisonQuarantine) (*dynamicSecretLifecycleAuthority, error) {
	var authority *dynamicSecretLifecycleAuthority
	err := log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := projectionHistoryHead(readCtx, log)
		if err != nil {
			return err
		}
		authority, err = classifyDynamicSecretLifecycleThrough(readCtx, log, head, quarantine...)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("projections: classify retained dynamic-secret lifecycle: %w", err)
	}
	return authority, nil
}

func classifyDynamicSecretLifecycleThrough(
	ctx context.Context,
	log *events.Log,
	head uint64,
	quarantine ...*tenantPoisonQuarantine,
) (*dynamicSecretLifecycleAuthority, error) {
	authority := newDynamicSecretLifecycleAuthority()
	authority.head = head
	var q *tenantPoisonQuarantine
	if len(quarantine) != 0 {
		q = quarantine[0]
	}
	classifier, err := classifyRetainedTenantLifecycle(ctx, log, head, q, authority.observe)
	if err != nil {
		return nil, err
	}
	authority.classifier, authority.quarantinePlan = classifier, classifier.plan
	return authority, nil
}

// ValidateRetainedDynamicSecretRevocationSource checks a recovered request at
// its original position in the tenant's lease history, before today's lease
// state can have advanced to a different attempt.
func ValidateRetainedDynamicSecretRevocationSource(ctx context.Context, log *events.Log, retained events.Event) error {
	source, err := DecodeDynamicSecretRevocationSource(retained)
	if err != nil {
		return err
	}
	authority := newDynamicSecretLifecycleAuthority()
	var matched bool
	types := []string{
		EventTenantRegistered, EventTenantOffboarded,
		EventDynamicSecretLeasePending, EventDynamicSecretLeasePrepared, EventDynamicSecretLeaseIssued,
		EventDynamicSecretLeaseIssuanceFailed, EventDynamicSecretLeaseRenewed,
		EventDynamicSecretLeaseRevocationRequested, EventDynamicSecretLeaseRevocationRetryRequested,
		EventDynamicSecretLeaseRevocationCompleted, EventDynamicSecretLeaseRevocationFailed,
		EventDynamicSecretOperationRequested, EventDynamicSecretOperationCompleted, EventDynamicSecretRenewalUnconfirmed,
	}
	if err := log.ReplayTenantTailThrough(ctx, retained.TenantID, 0, retained.Sequence, types, func(event events.Event) error {
		match, err := dynamicSecretLifecycleEventForLease(event, source.LeaseID)
		if err != nil || !match {
			return err
		}
		skip, err := authority.observe(event)
		if err != nil {
			return err
		}
		if event.Sequence == retained.Sequence {
			matched = !skip && sameDynamicSecretLifecycleEnvelope(event, retained, false)
		}
		return nil
	}); err != nil {
		return err
	}
	if !matched {
		return fmt.Errorf("%w: retained revoke source lacks its exact lease authority", store.ErrIdempotencyConflict)
	}
	return nil
}

// FindLegacyDynamicSecretIssuedSource resolves the issued result from writers
// that assigned a random event ID. The same lifecycle classifier used for
// rebuild verifies its preceding command and excludes erased registrations.
func FindLegacyDynamicSecretIssuedSource(ctx context.Context, log *events.Log, tenantID, leaseID string) (events.Event, bool, error) {
	authority := newDynamicSecretLifecycleAuthority()
	// The classifier keeps no payloads, so the issued events it accepted are
	// held here, for this one lease.
	accepted := map[string]events.Event{}
	types := []string{EventTenantRegistered, EventTenantOffboarded, EventDynamicSecretLeasePending, EventDynamicSecretLeaseIssued}
	err := log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := projectionHistoryHead(readCtx, log)
		if err != nil {
			return err
		}
		return log.ReplayTenantTailThrough(readCtx, tenantID, 0, head, types, func(event events.Event) error {
			match, err := dynamicSecretLifecycleEventForLease(event, leaseID)
			if err != nil || !match {
				return err
			}
			skip, err := authority.observe(event)
			if err == nil && !skip && event.Type == EventDynamicSecretLeaseIssued {
				accepted[event.ID] = event
			}
			return err
		})
	})
	if err != nil {
		return events.Event{}, false, err
	}
	lifecycle := authority.lifecycles[tenantID]
	lease := lifecycle.leases[leaseID]
	if !lifecycle.registered || lifecycle.offboarded || lease == nil || lease.issued == nil {
		return events.Event{}, false, nil
	}
	issued, ok := accepted[lease.issued.ID]
	if !ok || !lease.issued.sameContent(issued) || schemaVersionOf(issued) != events.DefaultSchemaVersion {
		return events.Event{}, false, nil
	}
	return issued, true, nil
}

func dynamicSecretLifecycleEventForLease(event events.Event, leaseID string) (bool, error) {
	if event.Type == EventTenantRegistered || event.Type == EventTenantOffboarded {
		return true, nil
	}
	if event.Type == EventDynamicSecretOperationRequested || event.Type == EventDynamicSecretOperationCompleted || event.Type == EventDynamicSecretRenewalUnconfirmed {
		var identity struct {
			LeaseID string `json:"lease_id"`
		}
		if err := json.Unmarshal(event.Data, &identity); err != nil {
			return false, err
		}
		return identity.LeaseID == leaseID, nil
	}
	var identity struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(event.Data, &identity); err != nil {
		return false, err
	}
	return identity.ID == leaseID, nil
}

func (a *dynamicSecretLifecycleAuthority) skip(event events.Event) (bool, error) {
	if event.Sequence <= a.head {
		_, skip := a.skipSequences[event.Sequence]
		return skip, nil
	}
	skip, err := a.observe(event)
	if err == nil && event.Sequence > a.head {
		a.head = event.Sequence
	}
	return skip, err
}

func (a *dynamicSecretLifecycleAuthority) observe(event events.Event) (bool, error) {
	if event.Sequence == 0 || event.Sequence > uint64(1<<63-1) {
		if isDynamicSecretLifecycleEvent(event) {
			return false, fmt.Errorf("projections: dynamic-secret lifecycle event sequence is outside PostgreSQL bigint")
		}
		return false, nil
	}
	if !isDynamicSecretLifecycleEvent(event) {
		return false, nil
	}
	if isDynamicSecretTransitionEventType(event.Type) && event.Time.IsZero() {
		return false, fmt.Errorf("projections: %s event timestamp is empty", event.Type)
	}

	lifecycle := a.lifecycles[event.TenantID]
	if lifecycle.leases == nil {
		lifecycle.leases = map[string]*dynamicSecretLifecycleLease{}
	}
	if lifecycle.operations == nil {
		lifecycle.operations = map[string]*dynamicSecretLifecycleOperation{}
	}

	skip := false
	switch event.Type {
	case EventTenantRegistered:
		if !lifecycle.registered || lifecycle.offboarded {
			lifecycle = dynamicSecretTenantLifecycle{
				registered: true,
				leases:     map[string]*dynamicSecretLifecycleLease{},
				operations: map[string]*dynamicSecretLifecycleOperation{},
			}
		}
	case EventTenantOffboarded:
		for leaseID, lease := range lifecycle.leases {
			a.erasedLeaseIDs[dynamicSecretLifecycleKey(event.TenantID, leaseID)] = struct{}{}
			if lease.epoch != "" {
				a.erasedLeaseEpochs[dynamicSecretLifecycleEpochKey(event.TenantID, lease.epoch, leaseID)] = struct{}{}
			}
			for sequence := range lease.sequences {
				a.skipSequences[sequence] = struct{}{}
			}
		}
		for operationID, operation := range lifecycle.operations {
			a.erasedOperationIDs[dynamicSecretLifecycleKey(event.TenantID, operationID)] = struct{}{}
			if operation.epoch != "" {
				a.erasedOperationEpoch[dynamicSecretLifecycleEpochKey(event.TenantID, operation.epoch, operationID)] = struct{}{}
			}
			for sequence := range operation.sequences {
				a.skipSequences[sequence] = struct{}{}
			}
		}
		lifecycle.leases = map[string]*dynamicSecretLifecycleLease{}
		lifecycle.operations = map[string]*dynamicSecretLifecycleOperation{}
		lifecycle.offboarded = true
		delete(a.seenByIdentity, event.TenantID)
	default:
		if err := ValidateSchemaVersion(event); err != nil {
			return false, err
		}
		digest := lifecycleEnvelopeDigest(event)
		seen := a.seenByIdentity[event.TenantID]
		if seen == nil {
			seen = map[string]string{}
			a.seenByIdentity[event.TenantID] = seen
		}
		if prior, ok := seen[event.ID]; ok {
			if prior != digest {
				return false, fmt.Errorf("%w: dynamic-secret event id %q has conflicting retained envelopes", events.ErrConflictingEventIdentity, event.ID)
			}
			a.skipSequences[event.Sequence] = struct{}{}
			skip = true
			break
		}
		seen[event.ID] = digest
		var err error
		skip, err = a.observeTransition(event, &lifecycle)
		if err != nil {
			return false, err
		}
		if skip {
			a.skipSequences[event.Sequence] = struct{}{}
		}
	}
	a.lifecycles[event.TenantID] = lifecycle
	return skip, nil
}

func (a *dynamicSecretLifecycleAuthority) observeTransition(
	event events.Event,
	lifecycle *dynamicSecretTenantLifecycle,
) (bool, error) {
	schema := schemaVersionOf(event)
	switch event.Type {
	case EventDynamicSecretLeasePending:
		var payload DynamicSecretLeasePending
		if err := decode(event, &payload); err != nil {
			return false, err
		}
		if payload.ID == "" || payload.IdempotencyKey == "" || payload.Provider == "" ||
			payload.Role == "" || payload.ExpiresAt.IsZero() || payload.HardExpiresAt.IsZero() {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		if err := payload.ValidateAWSHoneyPlan(schema); err != nil {
			return false, err
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, "issue-requested", payload.ID); err != nil {
			return false, err
		}
		if lifecycle.offboarded || a.erasedLease(event.TenantID, payload.TenantEpoch, payload.ID, schema) {
			return true, nil
		}
		if prior := lifecycle.leases[payload.ID]; prior != nil {
			if !prior.source.sameContent(event) {
				return false, fmt.Errorf("%w: dynamic-secret lease %s has conflicting pending sources", store.ErrIdempotencyConflict, payload.ID)
			}
			return true, nil
		}
		lifecycle.leases[payload.ID] = &dynamicSecretLifecycleLease{
			source: retainDynamicSecretEvent(event), epoch: payload.TenantEpoch,
			idempotencyKey: payload.IdempotencyKey, requestBinding: payload.RequestBinding,
			provider: payload.Provider, role: payload.Role,
			expiresAt: payload.ExpiresAt, hardExpiresAt: payload.HardExpiresAt,
			sequences: map[uint64]struct{}{event.Sequence: {}},
		}
		return false, nil
	case EventDynamicSecretLeasePrepared:
		var payload DynamicSecretLeasePrepared
		if err := decode(event, &payload); err != nil {
			return false, err
		}
		if payload.ID == "" || payload.Provider == "" || len(payload.SealedPreparation) == 0 {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, "provider-prepared", payload.ID); err != nil {
			return false, err
		}
		lease, skip, err := a.dynamicSecretLeaseForTransition(event, lifecycle, payload.TenantEpoch, payload.ID)
		if err != nil || skip {
			return skip, err
		}
		if lease.provider != payload.Provider {
			return false, fmt.Errorf("%w: dynamic-secret preparation does not own its pending command", store.ErrIdempotencyConflict)
		}
		return recordDynamicSecretSingleton(event, &lease.prepared, lease.sequences, "preparation")
	case EventDynamicSecretLeaseIssued:
		payload, _, err := DecodeDynamicSecretIssuedSource(event)
		if err != nil {
			return false, err
		}
		if payload.ID == "" || payload.IdempotencyKey == "" || payload.Provider == "" || payload.Role == "" ||
			payload.BackendRef == "" || len(payload.SealedCredential) == 0 ||
			payload.ExpiresAt.IsZero() || payload.HardExpiresAt.IsZero() {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, "provider-issued", payload.ID); err != nil {
			return false, err
		}
		lease, skip, err := a.dynamicSecretLeaseForTransition(event, lifecycle, payload.TenantEpoch, payload.ID)
		if err != nil || skip {
			return skip, err
		}
		if lease.idempotencyKey != payload.IdempotencyKey || lease.requestBinding != payload.RequestBinding ||
			lease.provider != payload.Provider || lease.role != payload.Role ||
			!samePostgresTime(lease.expiresAt, payload.ExpiresAt) ||
			!samePostgresTime(lease.hardExpiresAt, payload.HardExpiresAt) {
			return false, fmt.Errorf("%w: dynamic-secret issued result does not own its pending command", store.ErrIdempotencyConflict)
		}
		if lease.issuanceFailed != nil {
			return false, fmt.Errorf("%w: dynamic-secret lease %s has both issued and failed outcomes", store.ErrIdempotencyConflict, payload.ID)
		}
		duplicate, err := recordDynamicSecretSingleton(event, &lease.issued, lease.sequences, "issued result")
		if err == nil && !duplicate {
			lease.backendRef = payload.BackendRef
			lease.expiresAt = payload.ExpiresAt
		}
		return duplicate, err
	case EventDynamicSecretLeaseIssuanceFailed:
		var payload DynamicSecretLeaseIssuanceFailure
		if err := decode(event, &payload); err != nil {
			return false, err
		}
		if payload.ID == "" || payload.Error == "" {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, "provider-issue-failed", payload.ID); err != nil {
			return false, err
		}
		lease, skip, err := a.dynamicSecretLeaseForTransition(event, lifecycle, payload.TenantEpoch, payload.ID)
		if err != nil || skip {
			return skip, err
		}
		if lease.issued != nil {
			// Before the requested-expiry guard existed, a provider retry could
			// mint after the lease deadline. Projecting that issued event failed
			// the SQL time constraint, and generic outbox exhaustion then
			// appended a contradictory failure. The earlier issued event proves
			// a native credential exists and must remain visible for revocation.
			// Only that exact historical ordering and closed-set failure may be
			// reconciled; all other A/B outcomes still fail closed.
			if lease.issued.Time.After(lease.expiresAt) &&
				payload.Error == "external delivery exhausted its retry budget" {
				lease.sequences[event.Sequence] = struct{}{}
				return true, nil
			}
			return false, fmt.Errorf("%w: dynamic-secret lease %s has both issued and failed outcomes", store.ErrIdempotencyConflict, payload.ID)
		}
		return recordDynamicSecretSingleton(event, &lease.issuanceFailed, lease.sequences, "issuance failure")
	case EventDynamicSecretLeaseRenewed:
		var payload DynamicSecretLeaseRenewed
		if err := decode(event, &payload); err != nil {
			return false, err
		}
		if payload.ID == "" || payload.ExpiresAt.IsZero() ||
			(schema >= DynamicSecretEventSchemaVersion && payload.OperationID == "") {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, "lease-renewed", payload.OperationID); err != nil {
			return false, err
		}
		lease, skip, err := a.dynamicSecretLeaseForTransition(event, lifecycle, payload.TenantEpoch, payload.ID)
		if err != nil || skip {
			return skip, err
		}
		if lease.issued == nil || payload.ExpiresAt.After(lease.hardExpiresAt) {
			return false, fmt.Errorf("%w: dynamic-secret renewal does not own an active bounded lease", store.ErrIdempotencyConflict)
		}
		lease.expiresAt = payload.ExpiresAt
		lease.sequences[event.Sequence] = struct{}{}
		return false, nil
	case EventDynamicSecretLeaseRevocationRequested, EventDynamicSecretLeaseRevocationRetryRequested:
		source, err := DecodeDynamicSecretRevocationSource(event)
		if err != nil {
			return false, err
		}
		lease, skip, err := a.dynamicSecretLeaseForTransition(event, lifecycle, source.TenantEpoch, source.LeaseID)
		if err != nil || skip {
			return skip, err
		}
		if lease.issued == nil || lease.provider != source.Provider ||
			(source.LegacyRef != "" && lease.backendRef != source.LegacyRef) {
			return false, fmt.Errorf("%w: dynamic-secret revocation does not own its issued result", store.ErrIdempotencyConflict)
		}
		if event.Type == EventDynamicSecretLeaseRevocationRequested {
			if lease.revocationRequested != nil {
				// Older writers could retain two distinct-key requests before
				// either read model caught up. The first owns the provider outbox;
				// a later, independently bound command cannot enqueue a second
				// effect or stop projection for unrelated tenants.
				if schema >= DynamicSecretEventSchemaVersion {
					operation := lifecycle.operations[source.OperationID]
					if operation == nil || operation.action != "revoke" || operation.leaseID != source.LeaseID ||
						!sameDynamicSecretEpoch(schema, source.TenantEpoch, operation.epoch) {
						return false, fmt.Errorf("%w: duplicate dynamic-secret revocation lacks its bound command", store.ErrIdempotencyConflict)
					}
				}
				return true, nil
			}
			return recordDynamicSecretSingleton(event, &lease.revocationRequested, lease.sequences, "revocation request")
		}
		failed := lease.revocationFailed
		if lease.retryRequested != nil {
			failed = lease.retryOutcome
		}
		if lease.revocationRequested == nil || lease.revocationCompleted != nil ||
			failed == nil || failed.Type != EventDynamicSecretLeaseRevocationFailed {
			return false, fmt.Errorf("%w: dynamic-secret retry has no failed provider removal predecessor", store.ErrIdempotencyConflict)
		}
		if source.PreviousAttempt != "" {
			attempt := failed.attempt
			if attempt == "" {
				attempt = store.DynamicSecretInitialRevokeAttempt
			}
			if attempt != source.PreviousAttempt {
				return false, fmt.Errorf("%w: dynamic-secret retry names another failed attempt", store.ErrIdempotencyConflict)
			}
		}
		retry := retainDynamicSecretEvent(event)
		retry.attempt = source.OperationID
		lease.retryRequested = &retry
		lease.retryOutcome = nil
		lease.sequences[event.Sequence] = struct{}{}
		return false, nil
	case EventDynamicSecretLeaseRevocationCompleted:
		var payload DynamicSecretLeaseRevocationCompleted
		if err := decode(event, &payload); err != nil {
			return false, err
		}
		if payload.ID == "" {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		identity := payload.ID
		if payload.AttemptID != "" {
			identity = payload.AttemptID
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, "provider-revocation-completed", identity); err != nil {
			return false, err
		}
		lease, skip, err := a.dynamicSecretLeaseForTransition(event, lifecycle, payload.TenantEpoch, payload.ID)
		if err != nil || skip {
			return skip, err
		}
		if payload.AttemptID != "" {
			if !dynamicSecretRetryOutcomeMatches(lease, payload.AttemptID) || lease.revocationCompleted != nil {
				return false, fmt.Errorf("%w: dynamic-secret retry completion does not match its pending request", store.ErrIdempotencyConflict)
			}
			copyEvent := retainDynamicSecretEvent(event)
			lease.retryOutcome = &copyEvent
			lease.revocationCompleted = &copyEvent
			lease.sequences[event.Sequence] = struct{}{}
			return false, nil
		}
		if lease.revocationRequested == nil || lease.revocationFailed != nil || lease.retryRequested != nil {
			return false, fmt.Errorf("%w: dynamic-secret revocation completion has no live request or contradicts failure", store.ErrIdempotencyConflict)
		}
		return recordDynamicSecretSingleton(event, &lease.revocationCompleted, lease.sequences, "revocation completion")
	case EventDynamicSecretLeaseRevocationFailed:
		var payload DynamicSecretLeaseFailure
		if err := decode(event, &payload); err != nil {
			return false, err
		}
		if payload.ID == "" || payload.Error == "" {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		identity := payload.ID
		if payload.AttemptID != "" {
			identity = payload.AttemptID
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, "provider-revocation-failed", identity); err != nil {
			return false, err
		}
		lease, skip, err := a.dynamicSecretLeaseForTransition(event, lifecycle, payload.TenantEpoch, payload.ID)
		if err != nil || skip {
			return skip, err
		}
		if payload.AttemptID != "" {
			if !dynamicSecretRetryOutcomeMatches(lease, payload.AttemptID) || lease.revocationCompleted != nil {
				return false, fmt.Errorf("%w: dynamic-secret retry failure does not match its pending request", store.ErrIdempotencyConflict)
			}
			copyEvent := retainDynamicSecretEvent(event)
			copyEvent.attempt = payload.AttemptID
			lease.retryOutcome = &copyEvent
			lease.sequences[event.Sequence] = struct{}{}
			return false, nil
		}
		if lease.revocationRequested == nil || lease.revocationCompleted != nil || lease.retryRequested != nil {
			return false, fmt.Errorf("%w: dynamic-secret revocation failure has no live request or contradicts completion", store.ErrIdempotencyConflict)
		}
		return recordDynamicSecretSingleton(event, &lease.revocationFailed, lease.sequences, "revocation failure")
	case EventDynamicSecretOperationRequested:
		var payload DynamicSecretOperationRequested
		if err := decode(event, &payload); err != nil {
			return false, err
		}
		if payload.OperationID == "" || payload.IdempotencyKey == "" || payload.RequestBinding == "" ||
			payload.Action == "" || payload.LeaseID == "" || len(payload.Response) == 0 {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, "operation-requested", payload.OperationID); err != nil {
			return false, err
		}
		if lifecycle.offboarded || a.erasedOperation(event.TenantID, payload.TenantEpoch, payload.OperationID, schema) {
			return true, nil
		}
		lease := lifecycle.leases[payload.LeaseID]
		if lease == nil || !sameDynamicSecretEpoch(schema, payload.TenantEpoch, lease.epoch) {
			return false, fmt.Errorf("%w: dynamic-secret operation has no lease in its tenant lifecycle", store.ErrIdempotencyConflict)
		}
		if prior := lifecycle.operations[payload.OperationID]; prior != nil {
			if !prior.source.sameContent(event) {
				return false, fmt.Errorf("%w: dynamic-secret operation %s has conflicting request sources", store.ErrIdempotencyConflict, payload.OperationID)
			}
			return true, nil
		}
		lifecycle.operations[payload.OperationID] = &dynamicSecretLifecycleOperation{
			source: retainDynamicSecretEvent(event), epoch: payload.TenantEpoch, requestBinding: payload.RequestBinding,
			action: payload.Action, leaseID: payload.LeaseID,
			sequences: map[uint64]struct{}{event.Sequence: {}},
		}
		return false, nil
	case EventDynamicSecretOperationCompleted, EventDynamicSecretRenewalUnconfirmed:
		var payload DynamicSecretOperationCompleted
		if err := decode(event, &payload); err != nil {
			return false, err
		}
		if payload.OperationID == "" || payload.RequestBinding == "" || payload.Action == "" || payload.LeaseID == "" {
			return false, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		purpose, err := dynamicSecretOutcomePurpose(event.Type, payload.Action)
		if err != nil {
			return false, err
		}
		if err := validateDynamicSecretLifecycleIdentity(event, payload.TenantEpoch, purpose, payload.OperationID); err != nil {
			return false, err
		}
		if lifecycle.offboarded || a.erasedOperation(event.TenantID, payload.TenantEpoch, payload.OperationID, schema) {
			return true, nil
		}
		operation := lifecycle.operations[payload.OperationID]
		if operation == nil || !sameDynamicSecretEpoch(schema, payload.TenantEpoch, operation.epoch) ||
			operation.requestBinding != payload.RequestBinding || operation.action != payload.Action || operation.leaseID != payload.LeaseID {
			return false, fmt.Errorf("%w: dynamic-secret operation completion does not own its request", store.ErrIdempotencyConflict)
		}
		return recordDynamicSecretSingleton(event, &operation.completed, operation.sequences, "operation completion")
	default:
		return false, nil
	}
}

func (a *dynamicSecretLifecycleAuthority) dynamicSecretLeaseForTransition(
	event events.Event,
	lifecycle *dynamicSecretTenantLifecycle,
	epoch, leaseID string,
) (*dynamicSecretLifecycleLease, bool, error) {
	schema := schemaVersionOf(event)
	if lifecycle.offboarded || a.erasedLease(event.TenantID, epoch, leaseID, schema) {
		return nil, true, nil
	}
	lease := lifecycle.leases[leaseID]
	if lease == nil {
		return nil, false, fmt.Errorf("%w: dynamic-secret transition %s has no pending command in its tenant lifecycle", store.ErrIdempotencyConflict, event.Type)
	}
	if !sameDynamicSecretEpoch(schema, epoch, lease.epoch) {
		if _, erased := a.erasedLeaseEpochs[dynamicSecretLifecycleEpochKey(event.TenantID, epoch, leaseID)]; erased {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("%w: dynamic-secret transition %s crosses tenant epochs", store.ErrIdempotencyConflict, event.Type)
	}
	return lease, false, nil
}

func (a *dynamicSecretLifecycleAuthority) erasedLease(tenantID, epoch, leaseID string, schema int) bool {
	if schema < DynamicSecretEventSchemaVersion {
		_, erased := a.erasedLeaseIDs[dynamicSecretLifecycleKey(tenantID, leaseID)]
		return erased
	}
	_, erased := a.erasedLeaseEpochs[dynamicSecretLifecycleEpochKey(tenantID, epoch, leaseID)]
	return erased
}

func (a *dynamicSecretLifecycleAuthority) erasedOperation(tenantID, epoch, operationID string, schema int) bool {
	if schema < DynamicSecretEventSchemaVersion {
		_, erased := a.erasedOperationIDs[dynamicSecretLifecycleKey(tenantID, operationID)]
		return erased
	}
	_, erased := a.erasedOperationEpoch[dynamicSecretLifecycleEpochKey(tenantID, epoch, operationID)]
	return erased
}

func validateDynamicSecretLifecycleIdentity(event events.Event, epoch, purpose, commandID string) error {
	if schemaVersionOf(event) < DynamicSecretEventSchemaVersion {
		return nil
	}
	if event.ID == "" || event.TenantID == "" || epoch == "" || commandID == "" ||
		event.ID != store.DynamicSecretEventID(event.TenantID, epoch, purpose, commandID) {
		return fmt.Errorf("%w: %s event identity is not canonical", store.ErrIdempotencyConflict, event.Type)
	}
	return nil
}

func recordDynamicSecretSingleton(
	event events.Event,
	current **dynamicSecretRetainedEvent,
	sequences map[uint64]struct{},
	label string,
) (bool, error) {
	if *current != nil {
		if !(*current).sameContent(event) {
			return false, fmt.Errorf("%w: dynamic-secret %s has conflicting retained results", store.ErrIdempotencyConflict, label)
		}
		return true, nil
	}
	copyEvent := retainDynamicSecretEvent(event)
	*current = &copyEvent
	sequences[event.Sequence] = struct{}{}
	return false, nil
}

func dynamicSecretRetryOutcomeMatches(lease *dynamicSecretLifecycleLease, attemptID string) bool {
	if lease == nil || lease.retryRequested == nil || lease.retryOutcome != nil || attemptID == "" {
		return false
	}
	return lease.retryRequested.attempt == attemptID
}

func sameDynamicSecretEpoch(schema int, eventEpoch, sourceEpoch string) bool {
	return schema < DynamicSecretEventSchemaVersion || eventEpoch != "" && eventEpoch == sourceEpoch
}

// ignoreIdentity permits byte-exact legacy duplicates that were appended with a
// second random event ID. Time, schema, data, actor, type, and tenant must still
// match; a legacy result A/B pair therefore fails closed.
func sameDynamicSecretLifecycleEnvelope(left, right events.Event, ignoreIdentity bool) bool {
	left.Sequence = 0
	right.Sequence = 0
	if ignoreIdentity {
		left.ID = ""
		right.ID = ""
	}
	return left.ID == right.ID && left.Type == right.Type && left.TenantID == right.TenantID &&
		left.Time.Equal(right.Time) && left.SchemaVersion == right.SchemaVersion &&
		bytes.Equal(left.Data, right.Data) && reflect.DeepEqual(left.Actor, right.Actor)
}

func dynamicSecretLifecycleKey(tenantID, id string) string {
	return tenantID + "\x1f" + id
}

func dynamicSecretLifecycleEpochKey(tenantID, epoch, id string) string {
	return tenantID + "\x1f" + epoch + "\x1f" + id
}

func isDynamicSecretLifecycleEvent(event events.Event) bool {
	switch event.Type {
	case EventTenantRegistered, EventTenantOffboarded:
		return true
	default:
		return isDynamicSecretTransitionEventType(event.Type)
	}
}

func isDynamicSecretTransitionEventType(eventType string) bool {
	switch eventType {
	case EventDynamicSecretLeasePending,
		EventDynamicSecretLeasePrepared,
		EventDynamicSecretLeaseIssued,
		EventDynamicSecretLeaseIssuanceFailed,
		EventDynamicSecretLeaseRenewed,
		EventDynamicSecretLeaseRevocationRequested,
		EventDynamicSecretLeaseRevocationRetryRequested,
		EventDynamicSecretLeaseRevocationCompleted,
		EventDynamicSecretLeaseRevocationFailed,
		EventDynamicSecretOperationRequested,
		EventDynamicSecretOperationCompleted, EventDynamicSecretRenewalUnconfirmed:
		return true
	default:
		return false
	}
}

// lifecycleEnvelopeDigest is a fixed-size fingerprint of everything
// sameDynamicSecretLifecycleEnvelope compares for one event ID (all but the
// sequence). Equal digests mean equal envelopes; the lifecycle authorities
// keep it in place of the whole event (N0223, N0257).
// lifecycleContentDigest is lifecycleEnvelopeDigest without the event ID: equal
// for a byte-exact duplicate that an old writer appended under a second
// random ID.
func lifecycleContentDigest(event events.Event) string {
	event.ID = ""
	return lifecycleEnvelopeDigest(event)
}

func lifecycleEnvelopeDigest(event events.Event) string {
	actor, _ := json.Marshal(event.Actor)
	var b bytes.Buffer
	for _, part := range [][]byte{
		[]byte(event.ID), []byte(event.Type), []byte(event.TenantID),
		[]byte(event.Time.UTC().Format(time.RFC3339Nano)), []byte(fmt.Sprint(event.SchemaVersion)),
		event.Data, actor,
	} {
		fmt.Fprintf(&b, "%d:", len(part))
		b.Write(part)
	}
	return crypto.SHA256Hex(b.Bytes())
}

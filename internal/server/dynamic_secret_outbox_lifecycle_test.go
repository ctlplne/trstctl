// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

type issueOutboxProvider struct {
	name         string
	providerType string
	mu           sync.Mutex
	requests     []dynsecret.GenerateRequest
	revoked      []string
}

func TestDynamicSecretIssueDoesNotCreateCredentialAfterRequestedExpiry(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111126"
	ctx := context.Background()
	st, log, _, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	now := time.Now().UTC()
	pending := projections.DynamicSecretLeasePending{
		ID: "lease-expired-before-provider", IdempotencyKey: "expired-before-provider",
		RequestBinding: "sha256:expired-before-provider", Provider: provider.name, Role: "reader",
		ExpiresAt: now.Add(-time.Minute), HardExpiresAt: now.Add(10 * time.Minute),
	}
	data, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	event, err := log.Append(ctx, events.Event{
		Type: projections.EventDynamicSecretLeasePending, TenantID: tenant,
		Time: now.Add(-2 * time.Minute), Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := secretIntegrationProjector(st, log, nil, nil).Apply(ctx, event); err != nil {
		t.Fatal(err)
	}
	record, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	message, err := outbox.Get(ctx, tenant, record.IssueOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	handled, err := dispatcher.Deliver(ctx, orchestrator.Message{
		ID: message.ID, TenantID: tenant, Destination: message.Destination,
		IdempotencyKey: message.IdempotencyKey, Payload: message.Payload, Attempts: 1,
	})
	if !handled || err != nil {
		t.Fatalf("expired issuance handled=%t err=%v", handled, err)
	}
	if calls := provider.Requests(); len(calls) != 0 {
		t.Fatalf("expired issuance contacted provider %d times", len(calls))
	}
	record, err = st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	if record.State != store.DynamicSecretLeaseFailed {
		t.Fatalf("expired issuance state=%s, want failed", record.State)
	}
}

func TestDynamicSecretRequestRetryLeavesTerminalOutcomeToDispatcher(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111129"
	ctx := context.Background()
	st, log, kek, outbox, provider, _ := newDynamicSecretOutboxTestStack(t, tenant)
	epoch, err := st.DynamicSecretTenantEpoch(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	key := "retry-after-deadline"
	leaseID := "lease-" + uuid.NewSHA1(dynamicSecretLeaseNamespace, []byte(tenant+"\x00"+key)).String()
	now := time.Now().UTC().Truncate(time.Microsecond)
	pending := projections.DynamicSecretLeasePending{
		TenantEpoch: epoch, ID: leaseID, IdempotencyKey: key,
		RequestBinding: "sha256:retry-after-deadline", Provider: provider.name, Role: "reader",
		ExpiresAt: now.Add(-time.Minute), HardExpiresAt: now.Add(-time.Minute),
	}
	data, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	event, err := log.Append(ctx, events.Event{
		ID:   store.DynamicSecretEventID(tenant, epoch, "issue-requested", leaseID),
		Type: projections.EventDynamicSecretLeasePending, TenantID: tenant,
		Time: now.Add(-2 * time.Minute), SchemaVersion: projections.DynamicSecretEventSchemaVersion, Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := secretIntegrationProjector(st, log, nil, nil).Apply(ctx, event); err != nil {
		t.Fatal(err)
	}
	lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, func() {})
	if err != nil {
		t.Fatal(err)
	}
	retryCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_, _, _ = lifecycle.issue(retryCtx, provider.name, "reader", time.Minute, time.Minute, key, pending.RequestBinding)
	if _, found, err := log.EventByID(ctx, dynamicSecretEventID(tenant, epoch, "provider-issue-failed", leaseID)); err != nil || found {
		t.Fatalf("request retry wrote terminal outcome: found=%t err=%v", found, err)
	}
}

func TestDynamicSecretTerminalRetryRecoversCanonicalIssuedResult(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111127"
	ctx := context.Background()
	st, log, _, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	epoch, err := st.DynamicSecretTenantEpoch(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	pending := projections.DynamicSecretLeasePending{
		TenantEpoch: epoch, ID: "lease-issued-before-terminal", IdempotencyKey: "issued-before-terminal",
		RequestBinding: "sha256:issued-before-terminal", Provider: provider.name, Role: "reader",
		ExpiresAt: now.Add(5 * time.Minute), HardExpiresAt: now.Add(15 * time.Minute),
	}
	data, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	event, err := log.Append(ctx, events.Event{
		ID:   store.DynamicSecretEventID(tenant, epoch, "issue-requested", pending.ID),
		Type: projections.EventDynamicSecretLeasePending, TenantID: tenant,
		Time: now, SchemaVersion: projections.DynamicSecretEventSchemaVersion, Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := secretIntegrationProjector(st, log, nil, nil).Apply(ctx, event); err != nil {
		t.Fatal(err)
	}
	record, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	outboxRecord, err := outbox.Get(ctx, tenant, record.IssueOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	message := orchestrator.Message{ID: outboxRecord.ID, TenantID: tenant,
		Destination: outboxRecord.Destination, IdempotencyKey: outboxRecord.IdempotencyKey,
		Payload: outboxRecord.Payload, Attempts: 10}
	crash := errors.New("injected projection interruption after canonical append")
	dispatcher.afterCanonicalAppend = func(e events.Event) error {
		if e.Type == projections.EventDynamicSecretLeaseIssued {
			return crash
		}
		return nil
	}
	if handled, err := dispatcher.Deliver(ctx, message); !handled || !errors.Is(err, crash) {
		t.Fatalf("canonical append crash handled=%t err=%v", handled, err)
	}
	if len(provider.Requests()) != 1 {
		t.Fatalf("provider calls before recovery=%d", len(provider.Requests()))
	}
	dispatcher.afterCanonicalAppend = nil
	if handled, err := dispatcher.DeliverTerminalFailure(ctx, message, crash); !handled || !orchestrator.IsDeliveryDeferred(err) {
		t.Fatalf("terminal recovery handled=%t err=%v, want deferred finalization", handled, err)
	}
	if _, found, err := log.EventByID(ctx, dynamicSecretEventID(tenant, record.TenantEpoch, "provider-issue-failed", pending.ID)); err != nil || found {
		t.Fatalf("terminal failure event found=%t err=%v", found, err)
	}
	recovered, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil || recovered.State != store.DynamicSecretLeaseActive {
		t.Fatalf("recovered issued lease state=%s err=%v", recovered.State, err)
	}
	if handled, err := dispatcher.Deliver(ctx, message); !handled || err != nil {
		t.Fatalf("finalization replay handled=%t err=%v", handled, err)
	}
	if len(provider.Requests()) != 1 {
		t.Fatalf("provider calls after recovery=%d", len(provider.Requests()))
	}
}

func TestDynamicSecretExpiredIssuedResultIsNeverRevealed(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111128"
	ctx := context.Background()
	st, log, kek, outbox, provider, _ := newDynamicSecretOutboxTestStack(t, tenant)
	now := time.Now().UTC()
	pending := projections.DynamicSecretLeasePending{
		ID: "lease-late-result-hidden", IdempotencyKey: "late-result-hidden",
		RequestBinding: "sha256:late-result-hidden", Provider: provider.name, Role: "reader",
		ExpiresAt: now.Add(-time.Minute), HardExpiresAt: now.Add(10 * time.Minute),
	}
	data, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	event, err := log.Append(ctx, events.Event{Type: projections.EventDynamicSecretLeasePending,
		TenantID: tenant, Time: now.Add(-2 * time.Minute), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if err := secretIntegrationProjector(st, log, nil, nil).Apply(ctx, event); err != nil {
		t.Fatal(err)
	}
	record, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return st.ApplyDynamicSecretLeaseIssuedTx(ctx, tx, store.DynamicSecretLease{
			ID: record.ID, TenantID: tenant, TenantEpoch: record.TenantEpoch,
			IdempotencyKey: record.IdempotencyKey, RequestBinding: record.RequestBinding,
			Provider: record.Provider, Role: record.Role, BackendRef: "native-late-role",
			SealedCredential: []byte("sealed-unusable-credential"),
			IssuedAt:         now, ExpiresAt: record.ExpiresAt, HardExpiresAt: record.HardExpiresAt,
			UpdatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, func() {})
	if err != nil {
		t.Fatal(err)
	}
	lease, credential, err := lifecycle.waitForIssued(ctx, pending.ID)
	if err == nil || len(credential) != 0 || lease.ID != "" {
		t.Fatalf("expired result revealed: lease=%q credential_bytes=%d err=%v", lease.ID, len(credential), err)
	}
}

func (p *issueOutboxProvider) Name() string                      { return p.name }
func (p *issueOutboxProvider) MaximumTTL() time.Duration         { return time.Hour }
func (p *issueOutboxProvider) DynamicSecretProviderType() string { return p.providerType }
func (p *issueOutboxProvider) Generate(_ context.Context, req dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, req)
	if req.Role == "broken" {
		return dynsecret.Credential{}, errors.New("role \"broken\" does not exist")
	}
	return dynsecret.Credential{BackendRef: "native-principal-for-" + req.LeaseID, Secret: []byte("issued-only-by-outbox-worker")}, nil
}
func (p *issueOutboxProvider) Revoke(_ context.Context, ref string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.revoked = append(p.revoked, ref)
	return nil
}

func (p *issueOutboxProvider) Requests() []dynsecret.GenerateRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]dynsecret.GenerateRequest(nil), p.requests...)
}

func (p *issueOutboxProvider) Revocations() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.revoked...)
}

// PostgreSQL timestamptz stores microseconds, while Go and the immutable event
// payload retain nanoseconds. The worker must bind the outbox command to the
// exact value PostgreSQL can persist instead of rejecting its own round trip
// before the provider call.
func TestDynamicSecretIssueBindingSurvivesPostgresTimestampPrecision(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111125"
	ctx := context.Background()
	st, log, _, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)

	expiresAt := time.Date(2099, time.July, 12, 4, 5, 6, 123456789, time.UTC)
	hardExpiresAt := expiresAt.Add(30 * time.Minute)
	pending := projections.DynamicSecretLeasePending{
		ID: "lease-postgres-time-precision", IdempotencyKey: "issue-postgres-time-precision",
		RequestBinding: "sha256:postgres-time-precision", Provider: provider.name, Role: "reader",
		ExpiresAt: expiresAt, HardExpiresAt: hardExpiresAt,
	}
	data, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	event, err := log.Append(ctx, events.Event{
		Type: projections.EventDynamicSecretLeasePending, TenantID: tenant,
		Time: expiresAt.Add(-time.Hour), Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := secretIntegrationProjector(st, log, nil, nil).Apply(ctx, event); err != nil {
		t.Fatal(err)
	}
	record, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	if record.ExpiresAt.Equal(pending.ExpiresAt) {
		t.Fatal("test did not exercise PostgreSQL's sub-microsecond timestamp normalization")
	}
	message, err := outbox.Get(ctx, tenant, record.IssueOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	var changed projections.DynamicSecretIssueCommand
	if err := json.Unmarshal(message.Payload, &changed); err != nil {
		t.Fatal(err)
	}
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Microsecond)
	changedPayload, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	badHandled, badErr := dispatcher.Deliver(ctx, orchestrator.Message{
		ID: message.ID, TenantID: tenant, Destination: message.Destination,
		IdempotencyKey: message.IdempotencyKey, Payload: changedPayload, Attempts: 1,
	})
	if !badHandled || badErr == nil || len(provider.Requests()) != 0 {
		t.Fatalf("one-microsecond command change handled=%t err=%v provider_calls=%d, want fail-closed before provider", badHandled, badErr, len(provider.Requests()))
	}
	if err := json.Unmarshal(message.Payload, &changed); err != nil {
		t.Fatal(err)
	}
	changed.HardExpiresAt = changed.HardExpiresAt.Add(time.Microsecond)
	changedPayload, err = json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	badHandled, badErr = dispatcher.Deliver(ctx, orchestrator.Message{
		ID: message.ID, TenantID: tenant, Destination: message.Destination,
		IdempotencyKey: message.IdempotencyKey, Payload: changedPayload, Attempts: 1,
	})
	if !badHandled || badErr == nil || len(provider.Requests()) != 0 {
		t.Fatalf("one-microsecond hard-expiry change handled=%t err=%v provider_calls=%d, want fail-closed before provider", badHandled, badErr, len(provider.Requests()))
	}
	handled, err := dispatcher.Deliver(ctx, orchestrator.Message{
		ID: message.ID, TenantID: tenant, Destination: message.Destination,
		IdempotencyKey: message.IdempotencyKey, Payload: message.Payload, Attempts: 1,
	})
	if err != nil || !handled {
		t.Fatalf("PostgreSQL-normalized command binding handled=%t err=%v", handled, err)
	}
	if requests := provider.Requests(); len(requests) != 1 || requests[0].LeaseID != pending.ID {
		t.Fatalf("provider requests=%+v, want one request for %s", requests, pending.ID)
	}
	issued, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	if issued.State != store.DynamicSecretLeaseActive {
		t.Fatalf("lease state=%s, want active", issued.State)
	}
}

func TestDynamicSecretEpochBoundUpgradeCommandsRejectStaleEpochBeforeProviderAUD108(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111126"
	ctx := context.Background()
	st, log, _, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	projector := secretIntegrationProjector(st, log, nil, nil)
	epoch, err := st.DynamicSecretTenantEpoch(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	const staleEpoch = "00000000-0000-4000-8000-00000000dead"
	now := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	pending := projections.DynamicSecretLeasePending{
		ID: "lease-aud108-upgrade-command", IdempotencyKey: "aud108-upgrade-command",
		RequestBinding: "sha256:aud108-upgrade-command", Provider: provider.name, Role: "reader",
		ExpiresAt:     time.Date(2099, 8, 11, 13, 0, 0, 0, time.UTC),
		HardExpiresAt: time.Date(2099, 8, 11, 14, 0, 0, 0, time.UTC),
	}
	pendingData, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	pendingEvent, err := log.Append(ctx, events.Event{
		Type: projections.EventDynamicSecretLeasePending, TenantID: tenant,
		Time: now, Data: pendingData,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, pendingEvent); err != nil {
		t.Fatal(err)
	}
	lease, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	issueMessage, err := outbox.Get(ctx, tenant, lease.IssueOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	var issueCommand projections.DynamicSecretIssueCommand
	if err := json.Unmarshal(issueMessage.Payload, &issueCommand); err != nil {
		t.Fatal(err)
	}
	if issueCommand.TenantEpoch != epoch ||
		issueMessage.IdempotencyKey != store.DynamicSecretIssueOutboxIdempotencyKey(epoch, pending.ID) {
		t.Fatalf("upgraded issue command = epoch:%q key:%q, want epoch:%q canonical key",
			issueCommand.TenantEpoch, issueMessage.IdempotencyKey, epoch)
	}
	staleIssue := issueCommand
	staleIssue.TenantEpoch = staleEpoch
	staleIssuePayload, err := json.Marshal(staleIssue)
	if err != nil {
		t.Fatal(err)
	}
	issueDelivery := orchestrator.Message{
		ID: issueMessage.ID, TenantID: issueMessage.TenantID, Destination: issueMessage.Destination,
		IdempotencyKey: issueMessage.IdempotencyKey, Payload: issueMessage.Payload, Attempts: 1,
	}
	staleIssueMessage := issueDelivery
	staleIssueMessage.IdempotencyKey = store.DynamicSecretIssueOutboxIdempotencyKey(staleEpoch, pending.ID)
	staleIssueMessage.Payload = staleIssuePayload
	if handled, err := dispatcher.Deliver(ctx, staleIssueMessage); !handled || err == nil {
		t.Fatalf("stale-epoch issue dispatch = (handled:%t err:%v), want fail closed", handled, err)
	}
	if calls := len(provider.Requests()); calls != 0 {
		t.Fatalf("stale-epoch issue made %d provider calls, want zero", calls)
	}
	if handled, err := dispatcher.Deliver(ctx, issueDelivery); !handled || err != nil {
		t.Fatalf("exact upgraded issue dispatch = (handled:%t err:%v)", handled, err)
	}
	if calls := len(provider.Requests()); calls != 1 {
		t.Fatalf("exact upgraded issue made %d provider calls, want one", calls)
	}

	issued, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	revokeData, err := json.Marshal(projections.DynamicSecretLeaseRevocationRequested{
		ID: issued.ID, Provider: issued.Provider, BackendRef: issued.BackendRef,
	})
	if err != nil {
		t.Fatal(err)
	}
	revokeEvent, err := log.Append(ctx, events.Event{
		Type: projections.EventDynamicSecretLeaseRevocationRequested, TenantID: tenant,
		Time: now.Add(time.Minute), Data: revokeData,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, revokeEvent); err != nil {
		t.Fatal(err)
	}
	revoked, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil || revoked.RevokeOutboxID == nil {
		t.Fatalf("load upgraded revoke command lease = %+v err=%v", revoked, err)
	}
	revokeMessage, err := outbox.Get(ctx, tenant, *revoked.RevokeOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	var revokeCommand dynsecret.RevokeItem
	if err := json.Unmarshal(revokeMessage.Payload, &revokeCommand); err != nil {
		t.Fatal(err)
	}
	if revokeCommand.TenantEpoch != epoch ||
		revokeMessage.IdempotencyKey != store.DynamicSecretRevokeOutboxIdempotencyKey(epoch, pending.ID) {
		t.Fatalf("upgraded revoke command = epoch:%q key:%q, want epoch:%q canonical key",
			revokeCommand.TenantEpoch, revokeMessage.IdempotencyKey, epoch)
	}
	staleRevoke := revokeCommand
	staleRevoke.TenantEpoch = staleEpoch
	staleRevokePayload, err := json.Marshal(staleRevoke)
	if err != nil {
		t.Fatal(err)
	}
	revokeDelivery := orchestrator.Message{
		ID: revokeMessage.ID, TenantID: revokeMessage.TenantID, Destination: revokeMessage.Destination,
		IdempotencyKey: revokeMessage.IdempotencyKey, Payload: revokeMessage.Payload, Attempts: 1,
	}
	staleRevokeMessage := revokeDelivery
	staleRevokeMessage.IdempotencyKey = store.DynamicSecretRevokeOutboxIdempotencyKey(staleEpoch, pending.ID)
	staleRevokeMessage.Payload = staleRevokePayload
	if handled, err := dispatcher.Deliver(ctx, staleRevokeMessage); !handled || err == nil {
		t.Fatalf("stale-epoch revoke dispatch = (handled:%t err:%v), want fail closed", handled, err)
	}
	if calls := len(provider.Revocations()); calls != 0 {
		t.Fatalf("stale-epoch revoke made %d provider calls, want zero", calls)
	}
	if handled, err := dispatcher.Deliver(ctx, revokeDelivery); !handled || err != nil {
		t.Fatalf("exact upgraded revoke dispatch = (handled:%t err:%v)", handled, err)
	}
	if calls := len(provider.Revocations()); calls != 1 {
		t.Fatalf("exact upgraded revoke made %d provider calls, want one", calls)
	}
}

type preparedIssueOutboxProvider struct {
	*issueOutboxProvider
	prepares atomic.Int64
}

func (p *preparedIssueOutboxProvider) Prepare(_ context.Context, req dynsecret.GenerateRequest) ([]byte, error) {
	p.prepares.Add(1)
	return []byte("worker-preparation-for-" + req.LeaseID), nil
}

func (p *preparedIssueOutboxProvider) GeneratePrepared(ctx context.Context, req dynsecret.GenerateRequest, prepared []byte) (dynsecret.Credential, error) {
	if !bytes.Equal(prepared, []byte("worker-preparation-for-"+req.LeaseID)) {
		return dynsecret.Credential{}, errors.New("prepared identity changed before provider mutation")
	}
	return p.Generate(ctx, req)
}

func TestDynamicSecretPreparedAndIssuedHistoryFenceSurvivesDedupeExpiryAUD108(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111128"
	// JetStream enforces a 100 ms minimum duplicate window. Crossing three times
	// that minimum still proves correctness does not depend on broker retention.
	const duplicateWindow = 100 * time.Millisecond
	ctx := context.Background()
	st := newServerTestStore(t)
	kek, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x68}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kek.Destroy)
	log := openDynamicSecretValidatedTestLog(t, ctx, st, kek, events.WithDuplicateWindowForTesting(duplicateWindow))
	projector := secretIntegrationProjector(st, log, nil, nil)
	tenantData, err := json.Marshal(map[string]string{"name": "Dynamic Secret Retained Fence"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := log.Append(ctx, events.Event{
		Type: projections.EventTenantRegistered, TenantID: tenant, Data: tenantData,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, registered); err != nil {
		t.Fatal(err)
	}
	epoch, err := st.DynamicSecretTenantEpoch(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	pending := projections.DynamicSecretLeasePending{
		TenantEpoch: epoch, ID: "lease-retained-provider-fence",
		IdempotencyKey: "issue-retained-provider-fence", RequestBinding: "sha256:retained-provider-fence",
		Provider: "postgres-production", Role: "reader",
		ExpiresAt: now.Add(30 * time.Minute), HardExpiresAt: now.Add(time.Hour),
	}
	pendingData, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	pendingEvent, err := log.Append(ctx, events.Event{
		ID:   store.DynamicSecretEventID(tenant, epoch, "issue-requested", pending.ID),
		Type: projections.EventDynamicSecretLeasePending, TenantID: tenant,
		Time: now, SchemaVersion: projections.DynamicSecretEventSchemaVersion, Data: pendingData,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, pendingEvent); err != nil {
		t.Fatal(err)
	}
	record, err := st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	outbox := orchestrator.NewOutbox(st)
	queued, err := outbox.Get(ctx, tenant, record.IssueOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	message := orchestrator.Message{
		ID: queued.ID, TenantID: queued.TenantID, Destination: queued.Destination,
		IdempotencyKey: queued.IdempotencyKey, Payload: queued.Payload, Attempts: 1,
	}
	provider := &preparedIssueOutboxProvider{issueOutboxProvider: &issueOutboxProvider{name: pending.Provider}}
	preparedCrash := errors.New("test crash after prepared append")
	issuedCrash := errors.New("test crash after issued append")
	var crashedPrepared, crashedIssued bool
	dispatcher := &secretIntegrationOutboxDispatcher{
		dynamicProviders: DynamicSecretProviderRegistry{tenant: {provider}},
		kek:              kek, store: st, log: log,
		afterCanonicalAppend: func(event events.Event) error {
			switch event.Type {
			case projections.EventDynamicSecretLeasePrepared:
				if !crashedPrepared {
					crashedPrepared = true
					return preparedCrash
				}
			case projections.EventDynamicSecretLeaseIssued:
				if !crashedIssued {
					crashedIssued = true
					return issuedCrash
				}
			}
			return nil
		},
	}

	if handled, err := dispatcher.Deliver(ctx, message); !handled || !errors.Is(err, preparedCrash) {
		t.Fatalf("prepared append crash = (handled:%t err:%v)", handled, err)
	}
	if provider.prepares.Load() != 1 || len(provider.Requests()) != 0 {
		t.Fatalf("after prepared crash prepares=%d provider_calls=%d, want 1/0",
			provider.prepares.Load(), len(provider.Requests()))
	}
	time.Sleep(3 * duplicateWindow)
	message.Attempts++
	if handled, err := dispatcher.Deliver(ctx, message); !handled || !errors.Is(err, issuedCrash) {
		t.Fatalf("issued append crash = (handled:%t err:%v)", handled, err)
	}
	if provider.prepares.Load() != 1 || len(provider.Requests()) != 1 {
		t.Fatalf("after issued crash prepares=%d provider_calls=%d, want 1/1",
			provider.prepares.Load(), len(provider.Requests()))
	}
	time.Sleep(3 * duplicateWindow)
	message.Attempts++
	if handled, err := dispatcher.Deliver(ctx, message); !handled || err != nil {
		t.Fatalf("retained issued recovery = (handled:%t err:%v)", handled, err)
	}
	if provider.prepares.Load() != 1 || len(provider.Requests()) != 1 {
		t.Fatalf("retained history repeated provider work: prepares=%d calls=%d",
			provider.prepares.Load(), len(provider.Requests()))
	}
	record, err = st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil || record.State != store.DynamicSecretLeaseActive || len(record.SealedCredential) == 0 {
		t.Fatalf("recovered lease = %+v err=%v, want active sealed result", record, err)
	}

	revokeOperationID := "revoke-retained-provider-fence"
	revokeRequested := projections.DynamicSecretLeaseRevocationRequested{
		TenantEpoch: epoch, OperationID: revokeOperationID, ID: pending.ID,
		Provider: pending.Provider, BackendRef: record.BackendRef,
	}
	revokeData, err := json.Marshal(revokeRequested)
	if err != nil {
		t.Fatal(err)
	}
	revokeEvent, err := log.Append(ctx, events.Event{
		ID:   store.DynamicSecretEventID(tenant, epoch, "lease-revocation-requested", revokeOperationID),
		Type: projections.EventDynamicSecretLeaseRevocationRequested, TenantID: tenant,
		SchemaVersion: projections.DynamicSecretEventSchemaVersion, Data: revokeData,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, revokeEvent); err != nil {
		t.Fatal(err)
	}
	record, err = st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil || record.RevokeOutboxID == nil {
		t.Fatalf("revocation intent = %+v err=%v", record, err)
	}
	revokeQueued, err := outbox.Get(ctx, tenant, *record.RevokeOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	revokeMessage := orchestrator.Message{
		ID: revokeQueued.ID, TenantID: revokeQueued.TenantID, Destination: revokeQueued.Destination,
		IdempotencyKey: revokeQueued.IdempotencyKey, Payload: revokeQueued.Payload, Attempts: 1,
	}
	revocationCrash := errors.New("test crash after revocation completion append")
	crashedRevocation := false
	dispatcher.afterCanonicalAppend = func(event events.Event) error {
		if event.Type == projections.EventDynamicSecretLeaseRevocationCompleted && !crashedRevocation {
			crashedRevocation = true
			return revocationCrash
		}
		return nil
	}
	if handled, err := dispatcher.Deliver(ctx, revokeMessage); !handled || !errors.Is(err, revocationCrash) {
		t.Fatalf("revocation append crash = (handled:%t err:%v)", handled, err)
	}
	if got := len(provider.Revocations()); got != 1 {
		t.Fatalf("revocation calls after append crash=%d, want one", got)
	}
	time.Sleep(3 * duplicateWindow)
	revokeMessage.Attempts++
	if handled, err := dispatcher.Deliver(ctx, revokeMessage); !handled || err != nil {
		t.Fatalf("retained revocation recovery = (handled:%t err:%v)", handled, err)
	}
	if got := len(provider.Revocations()); got != 1 {
		t.Fatalf("retained revocation repeated provider deletion: calls=%d", got)
	}
	record, err = st.GetDynamicSecretLease(ctx, tenant, pending.ID)
	if err != nil || record.RevocationStatus != store.DynamicSecretRevocationCompleted ||
		record.RevocationCompletedAt == nil {
		t.Fatalf("recovered revocation = %+v err=%v", record, err)
	}
}

func TestDurableDynamicSecretIssueIsOutboxOnlyAndCrashReplaySafe(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111119"
	ctx := context.Background()
	st := newServerTestStore(t)
	kek, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x61}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kek.Destroy)
	log := openDynamicSecretValidatedTestLog(t, ctx, st, kek)
	projector := secretIntegrationProjector(st, log, nil, nil)
	tenantData, err := json.Marshal(map[string]string{"name": "Dynamic Secret Outbox Test"})
	if err != nil {
		t.Fatal(err)
	}
	tenantEvent, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: tenant, Data: tenantData})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, tenantEvent); err != nil {
		t.Fatal(err)
	}

	provider := &issueOutboxProvider{name: "postgres-production"}
	outbox := orchestrator.NewOutbox(st)
	dispatcher := &secretIntegrationOutboxDispatcher{
		dynamicProviders: DynamicSecretProviderRegistry{tenant: {provider}},
		kek:              kek, store: st, log: log,
	}
	// Hold the worker after its result is projected but before Dispatch can
	// mark the outbox delivered. IssueBound observes the committed lease, not
	// the worker's later bookkeeping. Exercise that crash window deliberately.
	handlerMayReturn := make(chan struct{})
	handler := orchestrator.HandlerFunc(func(ctx context.Context, message orchestrator.Message) error {
		handled, err := dispatcher.Deliver(ctx, message)
		if !handled && err == nil {
			return fmt.Errorf("test outbox did not handle %s", message.Destination)
		}
		if handled && err == nil && message.Destination == dynamicSecretIssueDestination {
			select {
			case <-handlerMayReturn:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return err
	})
	set := bulkhead.NewSet(bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 2, Queue: 4})
	srv := &Server{outbox: outbox, obHandler: handler, outboxWake: make(chan struct{}, 1), bulk: set}
	workerCtx, stopWorker := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		srv.RunDispatcher(workerCtx)
	}()
	t.Cleanup(func() {
		stopWorker()
		<-workerDone
		set.Close()
	})
	lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, srv.wakeOutbox)
	if err != nil {
		t.Fatal(err)
	}
	const requestBinding = "sha256:authenticated-principal-provider-role-ttl"
	lease, credential, err := lifecycle.IssueBound(ctx, provider.name, "reader", 30*time.Minute, "issue-outbox-once", requestBinding)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(credential)
	if !bytes.Equal(credential, []byte("issued-only-by-outbox-worker")) {
		t.Fatalf("issued credential mismatch")
	}
	requests := provider.Requests()
	if len(requests) != 1 || requests[0].LeaseID != lease.ID || requests[0].Role != "reader" {
		t.Fatalf("provider requests = %+v, want one deterministic worker request", requests)
	}

	record, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil {
		t.Fatal(err)
	}
	// CR-220: the worker passes the lease's registration epoch, which binds the
	// principal name the provider derives for it.
	if record.TenantEpoch == "" || requests[0].TenantEpoch != record.TenantEpoch {
		t.Fatalf("provider request epoch = %q, want the lease's %q", requests[0].TenantEpoch, record.TenantEpoch)
	}
	if record.State != store.DynamicSecretLeaseActive || record.IssueOutboxID == 0 || len(record.SealedCredential) == 0 || bytes.Contains(record.SealedCredential, credential) {
		t.Fatalf("durable issuance result is not active/outbox-linked/ciphertext-only: %+v", record)
	}
	if record.RequestBinding != requestBinding {
		t.Fatalf("durable lease request binding = %q, want %q", record.RequestBinding, requestBinding)
	}
	outboxRecord, err := outbox.Get(ctx, tenant, record.IssueOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	if outboxRecord.Status != "processing" || outboxRecord.Destination != dynamicSecretIssueDestination {
		t.Fatalf("issue outbox = %+v, want worker-held dynsecret.issue before finalization", outboxRecord)
	}

	// Simulate the process dying after the issued event/projector committed but
	// before the outbox worker finalized its claim. Redelivery observes the active
	// sealed result and must not call the provider again.
	handled, err := dispatcher.Deliver(ctx, orchestrator.Message{
		TenantID: tenant, Destination: outboxRecord.Destination, IdempotencyKey: outboxRecord.IdempotencyKey,
		Payload: outboxRecord.Payload, Attempts: outboxRecord.Attempts + 1,
	})
	if err != nil || !handled || len(provider.Requests()) != 1 {
		t.Fatalf("finalization replay handled=%t err=%v provider_calls=%d", handled, err, len(provider.Requests()))
	}

	// Now release the real worker and require its durable completion within the
	// existing outbox test deadline. This is not satisfied by the lease alone.
	close(handlerMayReturn)
	waitForOutboxStatus(t, outbox, tenant, record.IssueOutboxID, "delivered")

	// A new lifecycle instance models an API restart before its own idempotency
	// result committed. It replays the identical sealed credential and does not
	// dispatch or mint another upstream identity.
	restarted, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, func() {
		t.Fatal("active lease replay unexpectedly woke the dispatcher")
	})
	if err != nil {
		t.Fatal(err)
	}
	replayedLease, replayed, err := restarted.IssueBound(ctx, provider.name, "reader", 30*time.Minute, "issue-outbox-once", requestBinding)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(replayed)
	if replayedLease.ID != lease.ID || !bytes.Equal(replayed, credential) || len(provider.Requests()) != 1 {
		t.Fatal("restart replay changed the lease/credential or reminted upstream")
	}
	if _, collisionCredential, err := restarted.IssueBound(ctx, "missing-provider", "reader", 30*time.Minute, "issue-outbox-once", "sha256:changed-caller-command"); err == nil || len(collisionCredential) != 0 || len(provider.Requests()) != 1 {
		secret.Wipe(collisionCredential)
		t.Fatalf("durable binding collision err=%v credential_bytes=%d provider_calls=%d, want fail-closed/no credential/one call", err, len(collisionCredential), len(provider.Requests()))
	}

	if err := log.Replay(ctx, 1, func(event events.Event) error {
		if bytes.Contains(event.Data, credential) {
			return fmt.Errorf("plaintext credential appeared in event %s", event.Type)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDurableDynamicSecretConcurrentIssueUsesOneCanonicalIntent(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111122"
	ctx := context.Background()
	st, log, kek, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	srv, stop := startSecretIntegrationDispatcher(t, st, outbox, dispatcher)
	defer stop()
	lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, srv.wakeOutbox)
	if err != nil {
		t.Fatal(err)
	}

	type result struct {
		lease      dynsecret.Lease
		credential []byte
		err        error
	}
	const callers = 8
	results := make(chan result, callers)
	start := make(chan struct{})
	for range callers {
		go func() {
			<-start
			lease, credential, issueErr := lifecycle.IssueBound(ctx, provider.name, "reader", 30*time.Minute, "concurrent-exact-issue", "sha256:caller-a-provider-role-ttl")
			results <- result{lease: lease, credential: credential, err: issueErr}
		}()
	}
	close(start)
	var first result
	for i := range callers {
		got := <-results
		if got.err != nil {
			t.Fatalf("concurrent caller %d: %v", i, got.err)
		}
		defer secret.Wipe(got.credential)
		if i == 0 {
			first = got
			continue
		}
		if got.lease.ID != first.lease.ID || !got.lease.ExpiresAt.Equal(first.lease.ExpiresAt) || !bytes.Equal(got.credential, first.credential) {
			t.Fatalf("caller %d observed divergent canonical result: lease=%+v", i, got.lease)
		}
	}
	if calls := len(provider.Requests()); calls != 1 {
		t.Fatalf("provider issue calls=%d, want one", calls)
	}
	pendingEvents := 0
	if err := log.Replay(ctx, 1, func(event events.Event) error {
		if event.TenantID == tenant && event.Type == projections.EventDynamicSecretLeasePending {
			pendingEvents++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pendingEvents != 1 {
		t.Fatalf("canonical pending events=%d, want one", pendingEvents)
	}
	op, err := st.GetDynamicSecretOperationByIdempotencyKey(ctx, tenant, "concurrent-exact-issue")
	if err != nil || op.Status != store.DynamicSecretOperationCompleted || op.LeaseID != first.lease.ID {
		t.Fatalf("durable issue operation=%+v err=%v", op, err)
	}
}

func TestFailedDynamicSecretRevocationCanBeRetriedWithNewBoundCommand(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111138"
	ctx := context.Background()
	st, log, kek, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	srv, stop := startSecretIntegrationDispatcher(t, st, outbox, dispatcher)
	lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, srv.wakeOutbox)
	if err != nil {
		t.Fatal(err)
	}
	lease, credential, err := lifecycle.IssueBound(ctx, provider.name, "reader", 20*time.Minute, "retry-issue", "sha256:retry-issue")
	if err != nil {
		t.Fatal(err)
	}
	secret.Wipe(credential)
	stop()
	if _, err := lifecycle.RevokeBound(ctx, lease.ID, "retry-first-revoke", "sha256:retry-first-revoke"); err != nil {
		t.Fatal(err)
	}
	failed, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil || failed.RevokeOutboxID == nil {
		t.Fatalf("load pending provider removal: %+v, %v", failed, err)
	}
	first, err := outbox.Get(ctx, tenant, *failed.RevokeOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	message := orchestrator.Message{ID: first.ID, TenantID: tenant, Destination: first.Destination, IdempotencyKey: first.IdempotencyKey, Payload: first.Payload, Attempts: 10}
	if handled, err := dispatcher.DeliverTerminalFailure(ctx, message, errors.New("provider temporarily unavailable")); !handled || err != nil {
		t.Fatalf("record terminal provider failure: handled=%t err=%v", handled, err)
	}
	failed, err = st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil || failed.RevocationStatus != store.DynamicSecretRevocationFailed {
		t.Fatalf("terminal provider failure not projected: %+v, %v", failed, err)
	}
	retryReceipt, err := lifecycle.RevokeBound(ctx, lease.ID, "retry-revoke-after-repair", "sha256:retry-revoke-after-repair")
	if err != nil || retryReceipt.RevocationStatus != "pending" || retryReceipt.RevocationCompletedAt != nil {
		t.Fatalf("retry receipt must acknowledge queued provider removal: %+v, %v", retryReceipt, err)
	}
	retried, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil || retried.RevocationStatus != store.DynamicSecretRevocationPending || retried.RevokeOutboxID == nil || *retried.RevokeOutboxID == first.ID {
		t.Fatalf("failed removal was not requeued as a new bound provider command: %+v, %v", retried, err)
	}
	firstOutcomeID := dynamicSecretEventID(tenant, failed.TenantEpoch, "provider-revocation-failed", lease.ID)
	firstOutcome, found, err := log.EventByID(ctx, firstOutcomeID)
	if err != nil || !found {
		t.Fatalf("read first settled attempt: found=%t err=%v", found, err)
	}
	if err := projections.New(st).Apply(ctx, firstOutcome); err != nil {
		t.Fatalf("earlier terminal replay should acknowledge exact settled history: %v", err)
	}
	stillPending, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil || stillPending.RevocationStatus != store.DynamicSecretRevocationPending ||
		stillPending.RevokeOutboxID == nil || *stillPending.RevokeOutboxID != *retried.RevokeOutboxID {
		t.Fatalf("earlier terminal proof modified the active retry: %v", err)
	}
	second, err := outbox.Get(ctx, tenant, *retried.RevokeOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	secondMessage := orchestrator.Message{ID: second.ID, TenantID: tenant, Destination: second.Destination, IdempotencyKey: second.IdempotencyKey, Payload: second.Payload, Attempts: 10}
	if handled, err := dispatcher.DeliverTerminalFailure(ctx, secondMessage, errors.New("provider still unavailable")); !handled || err != nil {
		t.Fatalf("record repeated terminal provider failure: handled=%t err=%v", handled, err)
	}
	if latest, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID); err != nil || latest.RevocationStatus != store.DynamicSecretRevocationFailed || *latest.RevokeOutboxID != second.ID {
		t.Fatalf("repeated failure did not bind its own attempt: %+v, %v", latest, err)
	}
	thirdReceipt, err := lifecycle.RevokeBound(ctx, lease.ID, "retry-revoke-after-second-repair", "sha256:retry-revoke-after-second-repair")
	if err != nil || thirdReceipt.RevocationStatus != "pending" {
		t.Fatalf("second recovery attempt did not queue: %+v, %v", thirdReceipt, err)
	}
	thirdLease, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil || thirdLease.RevokeOutboxID == nil || *thirdLease.RevokeOutboxID == second.ID {
		t.Fatalf("second recovery attempt reused a failed command: %+v, %v", thirdLease, err)
	}
	third, err := outbox.Get(ctx, tenant, *thirdLease.RevokeOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	if handled, err := dispatcher.Deliver(ctx, orchestrator.Message{ID: third.ID, TenantID: tenant, Destination: third.Destination, IdempotencyKey: third.IdempotencyKey, Payload: third.Payload, Attempts: 1}); !handled || err != nil {
		t.Fatalf("retry provider removal: handled=%t err=%v", handled, err)
	}
	completed, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil || completed.RevocationStatus != store.DynamicSecretRevocationCompleted || len(provider.Revocations()) != 1 {
		t.Fatalf("retry did not complete exactly one provider removal: %+v revocations=%v err=%v", completed, provider.Revocations(), err)
	}
	setRecordedMethod := func(method string) {
		t.Helper()
		if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE dynamic_secret_leases SET revocation_method = $3
				WHERE tenant_id = $1 AND id = $2`, tenant, lease.ID, method)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	completedMessage := orchestrator.Message{ID: third.ID, TenantID: tenant, Destination: third.Destination,
		IdempotencyKey: third.IdempotencyKey, Payload: third.Payload, Attempts: 2}
	setRecordedMethod("native_expiry")
	if handled, err := dispatcher.Deliver(ctx, completedMessage); !handled || !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Errorf("settled replay accepted a different completion method: handled=%t err=%v", handled, err)
	}
	if len(provider.Revocations()) != 1 {
		t.Fatal("a settled outcome replay repeated provider delivery")
	}
	setRecordedMethod("")
	if _, err := lifecycle.RevokeBound(ctx, lease.ID, "retry-revoke-after-repair", "sha256:retry-revoke-after-repair"); err != nil {
		t.Fatalf("exact retry replay: %v", err)
	}
	if latest, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID); err != nil || *latest.RevokeOutboxID != third.ID {
		t.Fatalf("exact retry replay created another provider command: %+v, %v", latest, err)
	}
	if err := projections.New(st).Rebuild(ctx, log); err != nil {
		t.Fatalf("cold event replay after failed predecessor and completed retry: %v", err)
	}
	rebuilt, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil || rebuilt.RevocationStatus != store.DynamicSecretRevocationCompleted || rebuilt.RevokeOutboxID == nil || *rebuilt.RevokeOutboxID != third.ID {
		t.Fatalf("cold replay lost retry outcome or command binding: %+v, %v", rebuilt, err)
	}
}

func TestDurableDynamicSecretRenewRevokeReplayAndWorkerCrashFence(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111123"
	ctx := context.Background()
	st, log, kek, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	srv, stop := startSecretIntegrationDispatcher(t, st, outbox, dispatcher)
	defer stop()
	lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, srv.wakeOutbox)
	if err != nil {
		t.Fatal(err)
	}
	lease, credential, err := lifecycle.IssueBound(ctx, provider.name, "reader", 20*time.Minute, "lifecycle-issue", "sha256:caller-a-issue")
	if err != nil {
		t.Fatal(err)
	}
	secret.Wipe(credential)
	renewed, err := lifecycle.RenewBound(ctx, lease.ID, 5*time.Minute, "lifecycle-renew", "sha256:caller-a-renew-300")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := st.GetDynamicSecretLease(ctx, tenant, lease.ID)
	if err != nil {
		t.Fatal(err)
	}
	issueOutbox, err := outbox.Get(ctx, tenant, issued.IssueOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	issueMessage := orchestrator.Message{ID: issueOutbox.ID, TenantID: tenant,
		Destination: issueOutbox.Destination, IdempotencyKey: issueOutbox.IdempotencyKey,
		Payload: issueOutbox.Payload, Attempts: issueOutbox.Attempts + 1}
	if handled, err := dispatcher.Deliver(ctx, issueMessage); err != nil || !handled || len(provider.Requests()) != 1 {
		t.Fatalf("renewed lease must settle its original issue outbox without another provider call: handled=%t err=%v calls=%d", handled, err, len(provider.Requests()))
	}
	var changed projections.DynamicSecretIssueCommand
	if err := json.Unmarshal(issueMessage.Payload, &changed); err != nil {
		t.Fatal(err)
	}
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Minute)
	alteredPayload, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	alteredMessage := issueMessage
	alteredMessage.Payload = alteredPayload
	if handled, err := dispatcher.Deliver(ctx, alteredMessage); !handled || err == nil || len(provider.Requests()) != 1 {
		t.Fatalf("terminal lease accepted changed original issue deadline: handled=%t err=%v calls=%d", handled, err, len(provider.Requests()))
	}

	restarted, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, srv.wakeOutbox)
	if err != nil {
		t.Fatal(err)
	}
	replayedRenewal, err := restarted.RenewBound(ctx, lease.ID, 5*time.Minute, "lifecycle-renew", "sha256:caller-a-renew-300")
	if err != nil || !replayedRenewal.ExpiresAt.Equal(renewed.ExpiresAt) {
		t.Fatalf("restart renewal replay=%+v err=%v, want exact expiry %s", replayedRenewal, err, renewed.ExpiresAt)
	}
	if _, err := restarted.RenewBound(ctx, lease.ID, 40*time.Minute, "lifecycle-renew-past-hard-expiry", "sha256:caller-a-renew-2400"); !errors.Is(err, dynsecret.ErrLeaseHardExpiry) {
		t.Fatalf("over-limit renewal error=%v, want ErrLeaseHardExpiry", err)
	}
	if _, err := restarted.RenewBound(ctx, lease.ID, 5*time.Minute, "lifecycle-renew", "sha256:caller-b-renew-300"); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("changed renewal caller error=%v, want idempotency conflict", err)
	}

	revoked, err := restarted.RevokeBound(ctx, lease.ID, "lifecycle-revoke", "sha256:caller-a-revoke")
	if err != nil || revoked.State != dynsecret.LeaseRevoked {
		t.Fatalf("revoke result=%+v err=%v", revoked, err)
	}
	if handled, err := dispatcher.Deliver(ctx, issueMessage); err != nil || !handled || len(provider.Requests()) != 1 {
		t.Fatalf("revoked lease must settle its original issue outbox without another provider call: handled=%t err=%v calls=%d", handled, err, len(provider.Requests()))
	}
	deadline := time.Now().Add(3 * time.Second)
	var record store.DynamicSecretLease
	for {
		record, err = st.GetDynamicSecretLease(ctx, tenant, lease.ID)
		if err != nil {
			t.Fatal(err)
		}
		if record.RevocationStatus == store.DynamicSecretRevocationCompleted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("provider revocation did not complete: %+v", record)
		}
		time.Sleep(20 * time.Millisecond)
	}
	metadata, err := restarted.GetLeaseContext(ctx, lease.ID)
	if err != nil || metadata.RevocationStatus != "completed" || metadata.RevocationCompletedAt == nil || metadata.RevokedAt == nil || !metadata.HardExpiresAt.Equal(record.HardExpiresAt) {
		t.Fatalf("metadata hides actual provider completion or original renewal limit: %+v err=%v", metadata, err)
	}
	if revoked.RevocationStatus != "pending" || revoked.RevocationCompletedAt != nil || !renewed.HardExpiresAt.Equal(record.HardExpiresAt) {
		t.Fatalf("immutable mutation receipts misrepresent progress: renewed=%+v revoked=%+v", renewed, revoked)
	}
	if len(provider.Revocations()) != 1 || record.RevokeOutboxID == nil {
		t.Fatalf("provider revocations=%v outbox=%v", provider.Revocations(), record.RevokeOutboxID)
	}
	outboxRecord, err := outbox.Get(ctx, tenant, *record.RevokeOutboxID)
	if err != nil {
		t.Fatal(err)
	}
	// Model completion-event commit followed by worker death before ACK. The
	// projected completed status must fence the second external call.
	handled, err := dispatcher.Deliver(ctx, orchestrator.Message{
		ID: outboxRecord.ID, TenantID: tenant, Destination: outboxRecord.Destination,
		IdempotencyKey: outboxRecord.IdempotencyKey, Payload: outboxRecord.Payload,
		Attempts: outboxRecord.Attempts + 1,
	})
	if err != nil || !handled || len(provider.Revocations()) != 1 {
		t.Fatalf("post-completion redelivery handled=%t err=%v revocations=%v", handled, err, provider.Revocations())
	}
	replayedRevoke, err := restarted.RevokeBound(ctx, lease.ID, "lifecycle-revoke", "sha256:caller-a-revoke")
	if err != nil || replayedRevoke.State != dynsecret.LeaseRevoked || !replayedRevoke.ExpiresAt.Equal(revoked.ExpiresAt) {
		t.Fatalf("restart revoke replay=%+v err=%v", replayedRevoke, err)
	}
	if replayedRevoke.RevocationStatus != "pending" || replayedRevoke.RevocationCompletedAt != nil {
		t.Fatalf("replay replaced immutable pending receipt with later completion: %+v", replayedRevoke)
	}
	if _, err := restarted.RevokeBound(ctx, lease.ID, "lifecycle-revoke", "sha256:caller-b-revoke"); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("changed revoke caller error=%v, want idempotency conflict", err)
	}
	if _, err := restarted.RenewBound(ctx, lease.ID, time.Minute, "lifecycle-revoke", "sha256:caller-a-renew-with-revoke-key"); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("cross-action idempotency reuse error=%v, want conflict", err)
	}
	// A completed renewal owns its original response even after a later revoke.
	afterRevokeRenewReplay, err := restarted.RenewBound(ctx, lease.ID, 5*time.Minute, "lifecycle-renew", "sha256:caller-a-renew-300")
	if err != nil || afterRevokeRenewReplay.State != dynsecret.LeaseActive || !afterRevokeRenewReplay.ExpiresAt.Equal(renewed.ExpiresAt) {
		t.Fatalf("renewal response drifted after later revoke: %+v err=%v", afterRevokeRenewReplay, err)
	}
}

func TestKubernetesRenewalRotatesBoundTokenAndRevokesPredecessor(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111128"
	ctx := context.Background()
	st, log, kek, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	provider.providerType = "kubernetes"
	srv, stop := startSecretIntegrationDispatcher(t, st, outbox, dispatcher)
	defer stop()
	lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{provider}, st, log, kek, outbox, srv.wakeOutbox)
	if err != nil {
		t.Fatal(err)
	}
	first, credential, err := lifecycle.IssueBound(ctx, provider.name, "reader", 15*time.Minute, "k8s-issue", "sha256:k8s-issue")
	if err != nil {
		t.Fatal(err)
	}
	secret.Wipe(credential)
	if got := provider.Requests(); len(got) != 1 || got[0].TTL < 14*time.Minute || got[0].TTL > 15*time.Minute {
		t.Fatalf("Kubernetes native TTL = %+v, want requested lease TTL around 15m", got)
	}
	replacement, newCredential, err := lifecycle.RotateBound(ctx, first.ID, 5*time.Minute, "k8s-renew", "sha256:k8s-renew")
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(newCredential)
	if replacement.ID == first.ID || len(newCredential) == 0 {
		t.Fatalf("renewal did not return a replacement token lease: %+v", replacement)
	}
	if got := provider.Requests(); len(got) != 2 || got[1].TTL < 18*time.Minute || got[1].TTL > 20*time.Minute {
		t.Fatalf("replacement native TTL = %+v, want remaining extended lease", got)
	}
	if got := provider.Revocations(); len(got) != 1 || got[0] != first.BackendRef {
		t.Fatalf("predecessor revocations = %v", got)
	}
	replayed, replayCredential, err := lifecycle.RotateBound(ctx, first.ID, 5*time.Minute, "k8s-renew", "sha256:k8s-renew")
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(replayCredential)
	if replayed.ID != replacement.ID || !bytes.Equal(replayCredential, newCredential) || len(provider.Requests()) != 2 {
		t.Fatal("Kubernetes renewal replay created a second replacement")
	}
}

func startSecretIntegrationDispatcher(t *testing.T, st *store.Store, outbox *orchestrator.Outbox, dispatcher *secretIntegrationOutboxDispatcher) (*Server, func()) {
	t.Helper()
	handler := orchestrator.HandlerFunc(func(ctx context.Context, message orchestrator.Message) error {
		handled, err := dispatcher.Deliver(ctx, message)
		if !handled && err == nil {
			return fmt.Errorf("test outbox did not handle %s", message.Destination)
		}
		return err
	})
	set := bulkhead.NewSet(bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 4, Queue: 16})
	srv := &Server{outbox: outbox, obHandler: handler, outboxWake: make(chan struct{}, 1), bulk: set}
	workerCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.RunDispatcher(workerCtx)
	}()
	var once sync.Once
	return srv, func() {
		once.Do(func() {
			cancel()
			<-done
			set.Close()
		})
	}
}

// TestDynamicSecretRequestCannotDriveGlobalOutbox is the AN-6/AN-7 regression
// guard for served issuance. A request may wake the bounded dispatcher and poll
// its own projected lease, but it may never call Dispatch itself. It also must be
// able to complete through a second bounded worker while an unrelated destination
// is slow.
func TestDynamicSecretRequestCannotDriveGlobalOutbox(t *testing.T) {
	t.Run("no worker leaves unrelated and own intent pending", func(t *testing.T) {
		const tenant = "11111111-1111-4111-8111-111111111120"
		ctx := context.Background()
		st, log, kek, outbox, provider, _ := newDynamicSecretOutboxTestStack(t, tenant)
		preparedProvider := &preparedIssueOutboxProvider{issueOutboxProvider: provider}
		unrelatedID := enqueueDynamicSecretOutboxTest(t, ctx, st, outbox, tenant, "connector.unrelated", "unrelated-no-worker")
		wakeObserved := make(chan struct{}, 1)
		lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{preparedProvider}, st, log, kek, outbox, func() {
			select {
			case wakeObserved <- struct{}{}:
			default:
			}
		})
		if err != nil {
			t.Fatal(err)
		}

		requestCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		issueResult := make(chan error, 1)
		go func() {
			_, credential, issueErr := lifecycle.Issue(requestCtx, provider.name, "reader", 30*time.Minute, "no-inline-global-dispatch")
			secret.Wipe(credential)
			issueResult <- issueErr
		}()
		// The wake follows the durable issue event and outbox projection. Waiting
		// for it makes the no-worker assertion independent of database latency.
		watchdog := time.NewTimer(30 * time.Second)
		defer watchdog.Stop()
		select {
		case <-wakeObserved:
		case issueErr := <-issueResult:
			t.Fatalf("issue returned before the durable outbox wake: %v", issueErr)
		case <-watchdog.C:
			t.Fatal("issue did not persist its own outbox intent within 30 seconds")
		}
		select {
		case issueErr := <-issueResult:
			t.Fatalf("issue completed without a dispatcher: %v", issueErr)
		case <-time.After(150 * time.Millisecond):
		}
		cancel()
		select {
		case issueErr := <-issueResult:
			if !errors.Is(issueErr, context.Canceled) {
				t.Fatalf("issue without dispatcher error=%v, want cancellation while own projection remains pending", issueErr)
			}
		case <-watchdog.C:
			t.Fatal("issue did not stop after request cancellation")
		}
		if calls := len(provider.Requests()); calls != 0 {
			t.Fatalf("request goroutine called provider %d times without a dispatcher", calls)
		}
		if prepares := preparedProvider.prepares.Load(); prepares != 0 {
			t.Fatalf("request goroutine prepared provider identity %d times without a dispatcher", prepares)
		}
		unrelated, err := outbox.Get(ctx, tenant, unrelatedID)
		if err != nil {
			t.Fatal(err)
		}
		if unrelated.Status != "pending" || unrelated.Attempts != 0 {
			t.Fatalf("request dispatched unrelated outbox row: %+v", unrelated)
		}
		pending, err := outbox.Pending(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		var ownPending bool
		for _, record := range pending {
			if record.Destination == dynamicSecretIssueDestination && record.Status == "pending" && record.Attempts == 0 {
				ownPending = true
			}
		}
		if len(pending) != 2 || !ownPending {
			t.Fatalf("request should persist exactly unrelated+own pending intents, got %+v", pending)
		}
	})

	t.Run("bounded worker bypasses slow unrelated destination", func(t *testing.T) {
		const tenant = "11111111-1111-4111-8111-111111111121"
		ctx := context.Background()
		st, log, kek, outbox, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
		preparedProvider := &preparedIssueOutboxProvider{issueOutboxProvider: provider}
		dispatcher.dynamicProviders = DynamicSecretProviderRegistry{tenant: {preparedProvider}}
		slowStarted := make(chan struct{})
		releaseSlow := make(chan struct{})
		slowFinished := make(chan struct{})
		var slowCalls atomic.Int64
		handler := orchestrator.HandlerFunc(func(deliveryCtx context.Context, message orchestrator.Message) error {
			if message.Destination == "connector.slow" {
				slowCalls.Add(1)
				close(slowStarted)
				select {
				case <-releaseSlow:
					close(slowFinished)
					return nil
				case <-deliveryCtx.Done():
					return deliveryCtx.Err()
				}
			}
			handled, err := dispatcher.Deliver(deliveryCtx, message)
			if !handled && err == nil {
				return fmt.Errorf("test outbox did not handle %s", message.Destination)
			}
			return err
		})
		set := bulkhead.NewSet(bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 2, Queue: 4})
		srv := &Server{outbox: outbox, obHandler: handler, outboxWake: make(chan struct{}, 1), bulk: set}
		workerCtx, stopWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			srv.RunDispatcher(workerCtx)
		}()
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseSlow) }) }
		t.Cleanup(func() {
			release()
			stopWorker()
			<-workerDone
			set.Close()
		})

		enqueueDynamicSecretOutboxTest(t, ctx, st, outbox, tenant, "connector.slow", "slow-before-lease")
		srv.wakeOutbox()
		select {
		case <-slowStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("bounded dispatcher did not start unrelated slow destination")
		}

		lifecycle, err := newDurableDynamicSecretLifecycle(tenant, []dynsecret.Provider{preparedProvider}, st, log, kek, outbox, srv.wakeOutbox)
		if err != nil {
			t.Fatal(err)
		}
		type issueResult struct {
			leaseID    string
			credential []byte
			err        error
		}
		resultCh := make(chan issueResult, 1)
		requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		go func() {
			lease, credential, issueErr := lifecycle.Issue(requestCtx, provider.name, "reader", 30*time.Minute, "bypass-slow-destination")
			resultCh <- issueResult{leaseID: lease.ID, credential: credential, err: issueErr}
		}()
		var result issueResult
		select {
		case result = <-resultCh:
		case <-time.After(2 * time.Second):
			release()
			t.Fatal("lease request blocked behind an unrelated destination")
		}
		defer secret.Wipe(result.credential)
		if result.err != nil || !bytes.Equal(result.credential, []byte("issued-only-by-outbox-worker")) {
			t.Fatalf("lease result err=%v credential=%q", result.err, result.credential)
		}
		select {
		case <-slowFinished:
			t.Fatal("unrelated slow destination finished before the lease; test did not prove independent progress")
		default:
		}
		if calls := slowCalls.Load(); calls != 1 {
			t.Fatalf("unrelated slow destination calls=%d, want one background-worker call", calls)
		}
		if calls := len(provider.Requests()); calls != 1 {
			t.Fatalf("dynamic provider calls=%d, want one bounded-worker call", calls)
		}
		if prepares := preparedProvider.prepares.Load(); prepares != 1 {
			t.Fatalf("dynamic provider preparations=%d, want one bounded-worker preparation", prepares)
		}
		record, err := st.GetDynamicSecretLease(ctx, tenant, result.leaseID)
		if err != nil {
			t.Fatal(err)
		}
		if record.State != store.DynamicSecretLeaseActive || len(record.SealedPreparation) != 0 {
			t.Fatalf("terminal lease retained worker preparation: state=%s sealed_preparation=%d", record.State, len(record.SealedPreparation))
		}
		preparedEvents := 0
		if err := log.Replay(ctx, 1, func(event events.Event) error {
			if event.Type != projections.EventDynamicSecretLeasePrepared || event.TenantID != tenant {
				return nil
			}
			preparedEvents++
			if bytes.Contains(event.Data, []byte("worker-preparation-for-")) {
				return errors.New("worker preparation appeared in event plaintext")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if preparedEvents != 1 {
			t.Fatalf("prepared lifecycle events=%d, want one ciphertext-only event", preparedEvents)
		}
		release()
		select {
		case <-slowFinished:
		case <-time.After(2 * time.Second):
			t.Fatal("unrelated destination did not finish after release")
		}
	})
}

func newDynamicSecretOutboxTestStack(t *testing.T, tenant string) (*store.Store, *events.Log, seal.KeyWrapper, *orchestrator.Outbox, *issueOutboxProvider, *secretIntegrationOutboxDispatcher) {
	t.Helper()
	return newDynamicSecretOutboxTestStackWithLog(t, tenant, openDynamicSecretValidatedTestLog)
}

func newDynamicSecretOutboxTestStackWithLog(t *testing.T, tenant string,
	openLog func(*testing.T, context.Context, *store.Store, seal.KeyWrapper, ...events.OpenOption) *events.Log,
) (*store.Store, *events.Log, seal.KeyWrapper, *orchestrator.Outbox, *issueOutboxProvider, *secretIntegrationOutboxDispatcher) {
	t.Helper()
	ctx := context.Background()
	st := newServerTestStore(t)
	kek, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x62}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kek.Destroy)
	log := openLog(t, ctx, st, kek)
	projector := secretIntegrationProjector(st, log, nil, nil)
	tenantData, err := json.Marshal(map[string]string{"name": "Dynamic Secret Request Isolation Test"})
	if err != nil {
		t.Fatal(err)
	}
	tenantEvent, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: tenant, Data: tenantData})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, tenantEvent); err != nil {
		t.Fatal(err)
	}
	provider := &issueOutboxProvider{name: "postgres-production"}
	outbox := orchestrator.NewOutbox(st)
	dispatcher := &secretIntegrationOutboxDispatcher{
		dynamicProviders: DynamicSecretProviderRegistry{tenant: {provider}},
		kek:              kek, store: st, log: log,
	}
	return st, log, kek, outbox, provider, dispatcher
}

func openDynamicSecretValidatedTestLog(t *testing.T, ctx context.Context, st *store.Store, kek seal.KeyWrapper, options ...events.OpenOption) *events.Log {
	t.Helper()
	registry, err := tenantseal.NewLocalWrapperRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	access, err := tenantseal.NewAccess(st, kek, registry)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BootstrapRestoreAdmission(ctx); err != nil {
		t.Fatal(err)
	}
	options = append([]events.OpenOption{events.WithRequiredAppendAdmission(), CustodyValidatedEventIngressOption(st, access)}, options...)
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats")}, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

func enqueueDynamicSecretOutboxTest(t *testing.T, ctx context.Context, st *store.Store, outbox *orchestrator.Outbox, tenant, destination, idempotencyKey string) int64 {
	t.Helper()
	var id int64
	err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		var enqueueErr error
		id, enqueueErr = outbox.Enqueue(ctx, tx, orchestrator.Entry{
			TenantID: tenant, Destination: destination, IdempotencyKey: idempotencyKey, Payload: []byte(`{}`),
		})
		return enqueueErr
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// One lane holds every role of a provider. A role that the provider refuses must
// not open the circuit and hold back the lease of another role.
func TestDynamicSecretRefusedRoleDoesNotPauseAnother(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111131"
	ctx := context.Background()
	st, log, _, _, provider, dispatcher := newDynamicSecretOutboxTestStack(t, tenant)
	outbox := orchestrator.NewOutbox(st, orchestrator.WithCircuitBreaker(1, time.Hour))
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	for _, role := range []string{"broken", "reader"} {
		data, err := json.Marshal(projections.DynamicSecretLeasePending{
			ID: "lease-" + role, IdempotencyKey: "issue-" + role, RequestBinding: "sha256:" + role,
			Provider: provider.name, Role: role, ExpiresAt: expires, HardExpiresAt: expires,
		})
		if err != nil {
			t.Fatal(err)
		}
		event, err := log.Append(ctx, events.Event{Type: projections.EventDynamicSecretLeasePending, TenantID: tenant, Data: data})
		if err != nil {
			t.Fatal(err)
		}
		if err := secretIntegrationProjector(st, log, nil, nil).Apply(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := outbox.Dispatch(ctx, orchestrator.HandlerFunc(func(ctx context.Context, m orchestrator.Message) error {
		_, err := dispatcher.Deliver(ctx, m)
		return err
	})); err != nil {
		t.Fatal(err)
	}
	if calls := provider.Requests(); len(calls) != 2 {
		t.Fatalf("the provider was asked %d times; the refused role held back the other", len(calls))
	}
	record, err := st.GetDynamicSecretLease(ctx, tenant, "lease-reader")
	if err != nil || record.State != store.DynamicSecretLeaseActive {
		t.Fatalf("reader lease: %+v %v", record.State, err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestRetainedDynamicSecretLifecycleConflictQuarantinesOneTenant(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openSecretIntegrationsLog(t)
	appendFailure := appendRetainedDynamicSecretLease(t, log)
	appendFailure()
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantB,
		Data: ownerCreated(uuid.NewString(), "later owner")})

	p := projections.New(st)
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatalf("retained lifecycle conflict stopped another tenant: %v", err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || !quarantined {
		t.Fatalf("lifecycle tenant quarantine = %v, err = %v", quarantined, err)
	}
	if count := ownerCount(t, st, tenantB); count != 1 {
		t.Fatalf("healthy tenant owners = %d, want 1", count)
	}
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatalf("retained lifecycle conflict stopped rebuild: %v", err)
	}
	if count := ownerCount(t, st, tenantB); count != 1 {
		t.Fatalf("healthy tenant owners after rebuild = %d, want 1", count)
	}
	mustAppend(t, log, events.Event{Type: projections.EventTenantOffboarded, TenantID: tenantA,
		Data: []byte(`{"rows_deleted":1}`)})
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatalf("offboard after retained lifecycle conflict: %v", err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || quarantined {
		t.Fatalf("offboard retained prior lifecycle quarantine = %v, err = %v", quarantined, err)
	}
	mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA,
		Data: tenantRegistered("new lifecycle")})
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA,
		Data: ownerCreated(uuid.NewString(), "new owner")})
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatalf("new lifecycle catch-up after offboard: %v", err)
	}
	if count := ownerCount(t, st, tenantA); count != 1 {
		t.Fatalf("new lifecycle owners = %d, want 1", count)
	}
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatalf("new lifecycle rebuild after offboard: %v", err)
	}
	if count := ownerCount(t, st, tenantA); count != 1 {
		t.Fatalf("new lifecycle owners after rebuild = %d, want 1", count)
	}
}

func TestLiveDynamicSecretLifecycleConflictQuarantinesOneTenant(t *testing.T) {
	st := newStore(t)
	log := openSecretIntegrationsLog(t)
	appendFailure := appendRetainedDynamicSecretLease(t, log)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	projector := projections.New(st)
	if err := projector.ProjectCatchUp(ctx, log); err != nil {
		t.Fatalf("project established lease: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- projections.NewTailWorker(log, projector, nil, time.Second).Run(ctx) }()
	appendFailure()
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantB,
		Data: ownerCreated(uuid.NewString(), "later owner")})
	waitFor(t, func() bool {
		quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA)
		return err == nil && quarantined && ownerCount(t, st, tenantB) == 1
	}, 15*time.Second, "tenant-scoped lifecycle tail")
	if head, err := log.LastSequence(ctx); err != nil {
		t.Fatal(err)
	} else if checkpoint, err := st.ProjectionCheckpoint(ctx); err != nil || checkpoint < head {
		t.Fatalf("tail checkpoint = %d, head = %d, err = %v", checkpoint, head, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("tail stopped after tenant quarantine: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tail did not stop after cancellation")
	}
}

func TestRetainedSecretSyncLifecycleConflictQuarantinesOneTenant(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openSecretIntegrationsLog(t)
	for _, tenant := range []struct{ id, name string }{{tenantA, "sync tenant"}, {tenantB, "healthy tenant"}} {
		mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenant.id, Data: tenantRegistered(tenant.name)})
	}
	appendLegacySecretSyncEvent(t, log, projections.EventSecretSyncFailed, tenantA,
		projections.SecretSyncFailed{ID: uuid.NewString(), Attempts: 1, Error: "receiver unavailable"})
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantB,
		Data: ownerCreated(uuid.NewString(), "later owner")})

	p := projections.New(st)
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatalf("retained sync lifecycle stopped another tenant: %v", err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || !quarantined {
		t.Fatalf("sync lifecycle tenant quarantine = %v, err = %v", quarantined, err)
	}
	if count := ownerCount(t, st, tenantB); count != 1 {
		t.Fatalf("healthy tenant owners = %d, want 1", count)
	}
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatalf("retained sync lifecycle stopped rebuild: %v", err)
	}
	if count := ownerCount(t, st, tenantB); count != 1 {
		t.Fatalf("healthy tenant owners after rebuild = %d, want 1", count)
	}
}

func appendRetainedDynamicSecretLease(t *testing.T, log *events.Log) func() {
	t.Helper()
	base := time.Now().UTC().Truncate(time.Second)
	for _, tenant := range []struct{ id, name string }{{tenantA, "lease tenant"}, {tenantB, "healthy tenant"}} {
		mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenant.id, Data: tenantRegistered(tenant.name)})
	}
	epoch, leaseID := uuid.NewString(), uuid.NewString()
	appendLease := func(kind, purpose string, payload any) {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		mustAppend(t, log, events.Event{
			ID:   store.DynamicSecretEventID(tenantA, epoch, purpose, leaseID),
			Type: kind, TenantID: tenantA, SchemaVersion: projections.DynamicSecretEventSchemaVersion,
			Time: base, Data: data,
		})
	}
	appendLease(projections.EventDynamicSecretLeasePending, "issue-requested", projections.DynamicSecretLeasePending{
		TenantEpoch: epoch, ID: leaseID, IdempotencyKey: "one-command", RequestBinding: "sha256:one-command",
		Provider: "postgres", Role: "reader", ExpiresAt: base.Add(time.Hour), HardExpiresAt: base.Add(2 * time.Hour),
	})
	appendLease(projections.EventDynamicSecretLeaseIssued, "provider-issued", projections.DynamicSecretLeaseIssued{
		TenantEpoch: epoch, ID: leaseID, IdempotencyKey: "one-command", RequestBinding: "sha256:one-command",
		Provider: "postgres", Role: "reader", BackendRef: "native-lease",
		SealedCredential: secretIntegrationFixtureSeal(t, []byte("fixture"),
			[]byte(tenantA+"/dynamic-secret-lease/"+leaseID+"/postgres")),
		ExpiresAt: base.Add(time.Hour), HardExpiresAt: base.Add(2 * time.Hour),
	})
	return func() {
		appendLease(projections.EventDynamicSecretLeaseIssuanceFailed, "provider-issue-failed", projections.DynamicSecretLeaseIssuanceFailure{
			TenantEpoch: epoch, ID: leaseID, Error: "provider rejected request",
		})
	}
}

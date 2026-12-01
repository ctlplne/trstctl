// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agentid/delegation"
	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	"trstctl.com/trstctl/internal/app"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantseal"
)

func TestDirectEventAdmissionChecksReadModelBeforePublication(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	secondTenant := uuid.NewString()
	if err := h.srv.orch.RegisterTenant(ctx, secondTenant, "Second operating tenant", "projection-admission-second"); err != nil {
		t.Fatal(err)
	}
	policyID := uuid.NewString()
	data, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: policyID, Name: "Shared policy", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	first, err := log.Append(ctx, events.Event{
		Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: h.tenant, Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.proj.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	before, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	invalid, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: uuid.NewString(), Name: "", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{
		Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: secondTenant, Data: invalid,
	}); err == nil {
		t.Fatal("direct admission published a candidate the read model cannot accept")
	}
	if after, err := log.LastSequence(ctx); err != nil || after != before {
		t.Fatalf("source head after rejected candidate = %d, err=%v, want %d", after, err, before)
	}
}

func TestTenantRegistrationAdmissionChecksCurrentLifecycle(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered,
		TenantID: h.tenant, Data: []byte(`{"name":"Different tenant name"}`)}); err == nil {
		t.Fatal("registration admission accepted a conflicting tenant lifecycle")
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 0 {
		t.Fatalf("source head after registration refusal = %d, %v, want 0", head, err)
	}
	secondTenant := uuid.NewString()
	accepted, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered,
		TenantID: secondTenant, Data: []byte(`{"name":"Independent tenant"}`)})
	if err != nil {
		t.Fatalf("independent registration: %v", err)
	}
	if accepted.Sequence != 1 {
		t.Fatalf("independent registration sequence = %d, want 1", accepted.Sequence)
	}
	projector := projections.New(h.store, projections.WithCanonicalEventSource(log))
	if err := projector.ApplyRetainedTenantLifecycle(ctx, accepted); err != nil {
		t.Fatalf("project independent registration: %v", err)
	}
	registered, err := h.store.GetTenant(ctx, secondTenant)
	if err != nil || registered.Name != "Independent tenant" {
		t.Fatalf("independent tenant read model: tenant=%+v err=%v", registered, err)
	}
}

func TestTenantRegistrationAdmissionUsesProducerTransaction(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	tenantID := uuid.NewString()
	name := "Registration admission fixture"
	payload := []byte(`{"name":"Registration admission fixture"}`)
	event, err := orchestrator.ExecuteTenantRegistration(ctx, log, h.store,
		projections.New(h.store, projections.WithCanonicalEventSource(log)),
		orchestrator.NewIdempotency(h.store), orchestrator.TenantRegistrationCommand{
			TenantID: tenantID, Name: name, IdempotencyKey: "registration-admission",
			RequestMaterial: payload, PayloadAt: func(time.Time) ([]byte, error) {
				return append([]byte(nil), payload...), nil
			},
		})
	if err != nil {
		t.Fatalf("register tenant through admitted source: %v", err)
	}
	stored, err := h.store.GetTenant(t.Context(), tenantID)
	if err != nil || stored.Name != name || stored.EventSeq != event.Sequence {
		t.Fatalf("registered tenant = %+v, %v; event sequence %d", stored, err, event.Sequence)
	}
}

func TestTenantRegistrationServiceUsesItsEventSource(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	h.store.BindCanonicalEventSource(nil)
	svc := app.New(log, h.store, nil)
	defer svc.Close()
	tenantID := uuid.NewString()
	if err := svc.RegisterTenant(ctx, tenantID, "Service registration", "service-registration"); err != nil {
		t.Fatalf("service registration: %v", err)
	}
	if tenant, err := h.store.GetTenant(t.Context(), tenantID); err != nil || tenant.Name != "Service registration" {
		t.Fatalf("registered tenant = %+v, %v", tenant, err)
	}
}

func TestDirectEventAdmissionHonorsTenantProjectionQuarantine(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	secondTenant := uuid.NewString()
	if err := h.srv.orch.RegisterTenant(ctx, secondTenant, "Second operating tenant", "projection-quarantine-second"); err != nil {
		t.Fatal(err)
	}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if err := h.store.RecordProjectionTenantQuarantine(ctx, h.tenant, 1, "projection_rejected"); err != nil {
		t.Fatal(err)
	}
	before, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: uuid.NewString(), Name: "Operating route", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{
		Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: h.tenant, Data: data,
	}); !errors.Is(err, errProjectionTenantQuarantined) {
		t.Fatalf("quarantined tenant append = %v, want tenant admission refusal", err)
	}
	if after, err := log.LastSequence(ctx); err != nil || after != before {
		t.Fatalf("source head after refused tenant append = %d, err=%v, want %d", after, err, before)
	}
	if _, err := log.Append(ctx, events.Event{
		Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: secondTenant, Data: data,
	}); err != nil {
		t.Fatalf("operating tenant append: %v", err)
	}
}

func TestDirectEventAdmissionWaitsForTenantProjectionQuarantineCommit(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	secondTenant := uuid.NewString()
	if err := h.srv.orch.RegisterTenant(ctx, secondTenant, "Second operating tenant", "projection-quarantine-commit-second"); err != nil {
		t.Fatal(err)
	}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	data, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: uuid.NewString(), Name: "Operating route", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	staged := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	committed := make(chan error, 1)
	go func() {
		committed <- h.store.WithTenantProjection(ctx, h.tenant, func(tx pgx.Tx) error {
			if err := h.store.RecordProjectionTenantQuarantineTx(ctx, tx, h.tenant, 1, "projection_rejected"); err != nil {
				return err
			}
			close(staged)
			<-release
			return nil
		})
	}()
	select {
	case <-staged:
	case err := <-committed:
		t.Fatalf("stage tenant quarantine: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("tenant quarantine staging did not complete")
	}
	appendDone := make(chan error, 1)
	go func() {
		_, err := log.Append(ctx, events.Event{
			Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: h.tenant, Data: data,
		})
		appendDone <- err
	}()
	select {
	case err := <-appendDone:
		t.Fatalf("tenant append returned before quarantine commit: %v", err)
	case <-time.After(250 * time.Millisecond):
	}
	if _, err := log.Append(ctx, events.Event{
		Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: secondTenant, Data: data,
	}); err != nil {
		t.Fatalf("operating tenant append: %v", err)
	}
	close(release)
	if err := <-committed; err != nil {
		t.Fatalf("commit tenant quarantine: %v", err)
	}
	if err := <-appendDone; !errors.Is(err, errProjectionTenantQuarantined) {
		t.Fatalf("tenant append after quarantine commit = %v", err)
	}
	if after, err := log.LastSequence(ctx); err != nil || after != before+1 {
		t.Fatalf("source head after tenant quarantine = %d, err=%v, want %d", after, err, before+1)
	}
}

func TestStagedIngressPreservesProtectedControlBoundary(t *testing.T) {
	tenantID := uuid.NewString()
	for _, eventType := range []string{
		projections.EventTenantRegistered,
		projections.EventTenantOffboarded,
		projections.EventTenantEventProtectionRequested,
		projections.EventTenantEventProtectionActivated,
		projections.EventTenantEventProtectionHoldsCleared,
		projections.EventTenantEventProtectionDestroyed,
		audit.EventTypeArchived,
		"tenant.key_domain.sealed",
		"future.read_model.kind",
	} {
		if stagedCoreIngressEligible(events.Event{Type: eventType, TenantID: tenantID}) {
			t.Errorf("specialized event entered core staging: %s", eventType)
		}
	}
	if stagedCoreIngressEligible(events.Event{Type: "secret.created", TenantID: tenantID}) {
		t.Fatal("protected secret entered core staging")
	}
	if !projections.ProtectedCoreEvent(events.Event{Type: "secret.created", TenantID: tenantID}) {
		t.Fatal("protected secret skipped core admission")
	}
	if projections.ProtectedCoreEvent(events.Event{Type: projections.EventTenantOffboarded, TenantID: tenantID}) {
		t.Fatal("tenant lifecycle entered protected core admission")
	}
	if !stagedCoreIngressEligible(events.Event{Type: projections.EventOwnerCreated, TenantID: tenantID}) {
		t.Fatal("ordinary core event skipped staged validation")
	}
}

func TestSpecializedCoreIngressValidatesJSONBeforePublication(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	for _, eventType := range []string{
		projections.EventTenantRegistered,
		projections.EventTenantOffboarded,
		projections.EventTenantKeyDomainSealed,
		audit.EventTypeArchived,
	} {
		if !projections.CoreEventTypeKnown(eventType) {
			t.Fatalf("specialized event has no core schema: %s", eventType)
		}
		before, err := log.LastSequence(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(ctx, events.Event{
			Type: eventType, TenantID: h.tenant, Data: []byte(`{"name":`),
		}); err == nil {
			t.Errorf("specialized core event accepted an invalid JSON payload: %s", eventType)
		}
		if after, err := log.LastSequence(ctx); err != nil || after != before {
			t.Errorf("source head after invalid JSON = %d, err=%v, want %d", after, err, before)
		}
	}
	if _, err := log.Append(ctx, events.Event{
		Type: "future.opaque_record", TenantID: h.tenant, Data: []byte("opaque"),
	}); err != nil {
		t.Fatalf("forward-compatible opaque event: %v", err)
	}
}

func TestProtectedCoreIngressCommitsKeyedReceipt(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	runtime := &eventProtectionRuntime{}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		restoreEventIngressOptionWithCustody(h.store,
			func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	key := []byte("protected-ingress-test-key-32-byte")
	projector := projections.New(h.store, projections.WithCanonicalEventSource(log),
		projections.WithProtectedStagedDigest(func(material []byte) ([]byte, error) {
			return crypto.HMACSHA256(key, material), nil
		}))
	runtime.attachAdmissionProjector(projector)
	event, err := log.Append(ctx, events.Event{ID: uuid.NewString(),
		Type: projections.EventApplicationSecretDeleted, TenantID: h.tenant, Data: []byte(`{}`)})
	if err != nil {
		t.Fatalf("append protected core event: %v", err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		digest, found, err := h.store.StagedProjectionEventReceiptTx(ctx, tx,
			event.TenantID, event.ID, event.Sequence)
		if err != nil || !found || len(digest) != 32 {
			return errors.New("protected core read model has no keyed receipt")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, event); err != nil {
		t.Fatalf("replay exact protected core event: %v", err)
	}
}

func TestCommittedSourceEventRecoversAfterTenantTransactionRollback(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	policyID := uuid.NewString()
	data, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: policyID, Name: "Recovered route", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("roll back tenant transaction")
	var committed events.Event
	err = h.store.WithTenantEvent(ctx, h.tenant, func(eventCtx context.Context, _ pgx.Tx) error {
		var appendErr error
		committed, appendErr = log.Append(eventCtx, events.Event{
			Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: h.tenant, Data: data,
		})
		if appendErr != nil {
			return appendErr
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("transaction rollback: %v", err)
	}
	if committed.Sequence == 0 {
		t.Fatal("source acknowledgement was not retained")
	}
	if _, err := h.store.GetNotificationRoutingPolicy(ctx, h.tenant, policyID); err == nil {
		t.Fatal("rolled-back projection remained visible")
	}
	projector := projections.New(h.store, projections.WithCanonicalEventSource(log))
	if err := projector.Apply(ctx, committed); err != nil {
		t.Fatalf("replay committed source event: %v", err)
	}
	if _, err := h.store.GetNotificationRoutingPolicy(ctx, h.tenant, policyID); err != nil {
		t.Fatalf("replayed read model: %v", err)
	}
	operations, err := h.store.PendingCommandProjectionOperations(ctx, h.tenant, committed.ID)
	if err != nil || len(operations) != 0 {
		t.Fatalf("replay projection activity: operations=%v err=%v", operations, err)
	}
}

func TestRepeatedEventAdmissionSettlesProjectionActivity(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	policyID := uuid.NewString()
	data, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: policyID, Name: "Repeated route", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	event := events.Event{ID: uuid.NewString(), Time: time.Now().UTC(),
		Type: projections.EventNotificationRoutingPolicyUpserted, TenantID: h.tenant,
		SchemaVersion: 1, Data: data}
	for range 2 {
		if _, err := log.Append(ctx, event); err != nil {
			t.Fatalf("repeat event admission: %v", err)
		}
	}
	operations, err := h.store.PendingCommandProjectionOperations(ctx, h.tenant, event.ID)
	if err != nil || len(operations) != 0 {
		t.Fatalf("pending projection activity after repeated admission: operations=%v err=%v", operations, err)
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 1 {
		t.Fatalf("source head after repeated admission: head=%d err=%v", head, err)
	}
	if _, err := h.store.GetNotificationRoutingPolicy(ctx, h.tenant, policyID); err != nil {
		t.Fatal(err)
	}
}

func TestFutureEventAdmissionPreservesReplayWithoutCoreReceipt(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		CustodyValidatedEventIngressOption(h.store, publicJournalIngressAccess{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	event, err := log.Append(ctx, events.Event{Type: "future.read_model.kind", TenantID: h.tenant,
		Data: []byte(`{"value":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	applied, err := h.store.ProjectionAppliedEventReceipt(ctx, h.tenant, event.ID, event.Sequence)
	if err != nil || applied {
		t.Fatalf("future event has a core receipt: applied=%t err=%v", applied, err)
	}
}

func TestKnownCoreAdmissionWaitsForReadModelCatchUp(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	runtime := &eventProtectionRuntime{}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		restoreEventIngressOptionWithCustody(h.store,
			func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	policyID := uuid.NewString()
	data, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: policyID, Name: "Ready route", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	candidate := events.Event{Type: projections.EventNotificationRoutingPolicyUpserted,
		TenantID: h.tenant, Data: data}
	if _, err := log.Append(ctx, candidate); !errors.Is(err, errProjectionAdmissionNotReady) {
		t.Fatalf("core admission before read-model catch-up: %v", err)
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 0 {
		t.Fatalf("source head before read-model catch-up: head=%d err=%v", head, err)
	}
	runtime.attachAdmissionProjector(projections.New(h.store, projections.WithCanonicalEventSource(log)))
	if _, err := log.Append(ctx, candidate); err != nil {
		t.Fatalf("core admission after read-model catch-up: %v", err)
	}
	if _, err := h.store.GetNotificationRoutingPolicy(ctx, h.tenant, policyID); err != nil {
		t.Fatalf("committed read model: %v", err)
	}
}

func TestAttachedProjectorValidatesDirectEvent(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	runtime := &eventProtectionRuntime{}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		restoreEventIngressOptionWithCustody(h.store,
			func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	runtime.attachAdmissionProjector(projections.New(h.store, projections.WithCanonicalEventSource(log)))
	data, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID: uuid.NewString(), Name: "", ScopeKind: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{Type: projections.EventNotificationRoutingPolicyUpserted,
		TenantID: h.tenant, Data: data}); err == nil {
		t.Fatal("attached projector accepted an unprojectable event")
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 0 {
		t.Fatalf("source advanced before attached projection: head=%d err=%v", head, err)
	}
}

type admissionExtensionPreview struct{ applied int }

type admissionWithoutTransaction struct{ applied int }

func (*admissionWithoutTransaction) Name() string                { return "admission-without-transaction" }
func (*admissionWithoutTransaction) Reset(context.Context) error { return nil }
func (p *admissionWithoutTransaction) Apply(context.Context, events.Event) error {
	p.applied++
	return nil
}

func TestEventAdmissionRequiresPreviewableProjection(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	runtime := &eventProtectionRuntime{}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		restoreEventIngressOptionWithCustody(h.store,
			func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	extension := &admissionWithoutTransaction{}
	runtime.attachAdmissionProjector(projections.New(h.store,
		projections.WithCanonicalEventSource(log), projections.WithEventProjection(extension)))
	for _, candidate := range []events.Event{
		{Type: projections.EventOwnerCreated, TenantID: h.tenant,
			Data: []byte(`{"id":"a09e83c6-fdbe-4ca4-9e3c-c9f8dcd32001","kind":"Service","name":"Previewed owner"}`)},
		{Type: "test.extension.created", TenantID: h.tenant,
			Data: []byte(`{"name":"Previewed extension"}`)},
	} {
		if _, err := log.Append(ctx, candidate); !errors.Is(err, projections.ErrProjectionAdmissionUnavailable) {
			t.Fatalf("projection without transaction admission = %v; want preview refusal", err)
		}
		if head, err := log.LastSequence(ctx); err != nil || head != 0 {
			t.Fatalf("source head after preview refusal = %d, %v; want 0", head, err)
		}
	}
	if extension.applied != 0 {
		t.Fatalf("unpreviewed projection applied %d events", extension.applied)
	}
}

func (*admissionExtensionPreview) Name() string { return "admission-extension-preview" }
func (p *admissionExtensionPreview) Reset(context.Context) error {
	p.applied = 0
	return nil
}
func (*admissionExtensionPreview) ResetTx(context.Context, pgx.Tx) error { return nil }
func (p *admissionExtensionPreview) Apply(_ context.Context, event events.Event) error {
	if event.Type == "test.extension.created" {
		p.applied++
	}
	return nil
}
func (*admissionExtensionPreview) ApplyTx(ctx context.Context, tx pgx.Tx, event events.Event) error {
	if event.Type == "test.extension.created" {
		var created struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(event.Data, &created); err != nil {
			return err
		}
		if created.Name == "Refused" {
			return errors.New("extension projection refused created data")
		}
		return nil
	}
	if event.Type != projections.EventOwnerCreated {
		return nil
	}
	var created projections.OwnerCreated
	if err := json.Unmarshal(event.Data, &created); err != nil {
		return err
	}
	if created.Name == "Refused" {
		return errors.New("extension projection refused owner data")
	}
	var previewName string
	return tx.QueryRow(ctx, `UPDATE owners SET name = $3 WHERE tenant_id = $1 AND id = $2 RETURNING name`,
		event.TenantID, created.ID, "preview-only").Scan(&previewName)
}

func TestStagedIngressValidatesTransactionalExtensionsBeforePublish(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	runtime := &eventProtectionRuntime{}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		restoreEventIngressOptionWithCustody(h.store,
			func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	runtime.attachAdmissionProjector(projections.New(h.store,
		projections.WithCanonicalEventSource(log),
		projections.WithEventProjection(&admissionExtensionPreview{})))
	appendOwner := func(id, name string) error {
		t.Helper()
		data, err := json.Marshal(projections.OwnerCreated{ID: id, Kind: "Service", Name: name})
		if err != nil {
			return err
		}
		_, err = log.Append(ctx, events.Event{Type: projections.EventOwnerCreated,
			TenantID: h.tenant, Data: data})
		return err
	}
	rejectedID := uuid.NewString()
	if err := appendOwner(rejectedID, "Refused"); err == nil {
		t.Fatal("transactional extension validation accepted a refused event")
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 0 {
		t.Fatalf("source head after extension refusal = %d, err=%v, want 0", head, err)
	}
	if _, err := h.store.GetOwner(ctx, h.tenant, rejectedID); err == nil {
		t.Fatal("refused owner has a committed read row")
	}
	acceptedID := uuid.NewString()
	if err := appendOwner(acceptedID, "Expected"); err != nil {
		t.Fatalf("admit owner accepted by extension: %v", err)
	}
	owner, err := h.store.GetOwner(ctx, h.tenant, acceptedID)
	if err != nil || owner.Name != "Expected" {
		t.Fatalf("owner after extension preview: owner=%+v err=%v", owner, err)
	}
}

func TestExtensionOnlyAdmissionValidatesTransactionalProjectionBeforePublish(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	runtime := &eventProtectionRuntime{}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		restoreEventIngressOptionWithCustody(h.store,
			func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	appendCreated := func(name string) (events.Event, error) {
		t.Helper()
		data, err := json.Marshal(struct {
			Name string `json:"name"`
		}{Name: name})
		if err != nil {
			return events.Event{}, err
		}
		return log.Append(ctx, events.Event{Type: "test.extension.created", TenantID: h.tenant, Data: data})
	}
	if _, err := appendCreated("Pending"); !errors.Is(err, errProjectionAdmissionNotReady) {
		t.Fatalf("extension admission before read-model catch-up: %v", err)
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 0 {
		t.Fatalf("source head before extension admission = %d, err=%v, want 0", head, err)
	}
	extension := &admissionExtensionPreview{}
	projector := projections.New(h.store,
		projections.WithCanonicalEventSource(log),
		projections.WithEventProjection(extension))
	if err := projector.ProjectCatchUp(ctx, log); err != nil {
		t.Fatalf("catch up extension projection: %v", err)
	}
	if extension.applied != 0 {
		t.Fatalf("extension replay applied %d events before attachment, want 0", extension.applied)
	}
	runtime.attachAdmissionProjector(projector)
	if _, err := appendCreated("Refused"); err == nil {
		t.Fatal("transactional extension validation accepted a refused extension event")
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 0 {
		t.Fatalf("source head after extension refusal = %d, err=%v, want 0", head, err)
	}
	accepted, err := appendCreated("Expected")
	if err != nil {
		t.Fatalf("admit extension event: %v", err)
	}
	if accepted.Sequence != 1 {
		t.Fatalf("accepted extension event sequence = %d, want 1", accepted.Sequence)
	}
	if applied, err := h.store.ProjectionAppliedEventReceipt(ctx, h.tenant, accepted.ID, accepted.Sequence); err != nil || applied {
		t.Fatalf("extension-only event has a core receipt: applied=%t err=%v", applied, err)
	}
}

func TestVerifiedRootRecoveryAdmissionIsLimitedToItsSourceEvents(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	runtime := &eventProtectionRuntime{}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		restoreEventIngressOptionWithCustody(h.store,
			func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	root, err := delegation.Encode(delegation.RootAnchorRegisteredV1{
		TenantID: h.tenant, KeyID: "recovered-root", PublicDER: []byte{1, 2, 3}, AuthRef: "signer:verified",
	})
	if err != nil {
		t.Fatal(err)
	}
	root.ID = delegation.RootAnchorEventID(h.tenant, "recovered-root")
	if _, err := log.Append(ctx, root); !errors.Is(err, errProjectionAdmissionNotReady) {
		t.Fatalf("root source without recovery authority: %v", err)
	}
	recoveryCtx := context.WithValue(ctx, verifiedRootRecoveryAdmissionContextKey{}, true)
	unsupported := root
	unsupported.SchemaVersion++
	if _, err := log.Append(recoveryCtx, unsupported); !errors.Is(err, errProjectionAdmissionNotReady) {
		t.Fatalf("unsupported root recovery source: %v", err)
	}
	if _, err := log.Append(recoveryCtx, events.Event{
		Type: "test.extension.created", TenantID: h.tenant, Data: []byte(`{"name":"other"}`),
	}); !errors.Is(err, errProjectionAdmissionNotReady) {
		t.Fatalf("unrelated extension under root recovery authority: %v", err)
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 0 {
		t.Fatalf("source head before verified recovery = %d, err=%v", head, err)
	}
	if _, err := log.Append(recoveryCtx, root); err != nil {
		t.Fatalf("verified root recovery source: %v", err)
	}
	unprovisioned, err := delegation.Encode(delegation.RootAnchorUnprovisionedV1{
		TenantID: h.tenant, KeyID: "absent-root", PublicDER: []byte{4, 5, 6},
		AuthRef: "signer:absent", Reason: delegation.RootAnchorUnprovisionedReasonSignerAbsent,
	})
	if err != nil {
		t.Fatal(err)
	}
	unprovisioned.ID = delegation.RootAnchorUnprovisionedEventID(h.tenant, "absent-root")
	if _, err := log.Append(recoveryCtx, unprovisioned); err != nil {
		t.Fatalf("verified signer-absent root source: %v", err)
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 2 {
		t.Fatalf("source head after verified recovery = %d, err=%v", head, err)
	}
}

type admissionRootReader struct {
	publicDER []byte
	authRef   string
}

func (r admissionRootReader) ReadAgentRootAnchor(_ context.Context, _, _ string) ([]byte, string, error) {
	return r.publicDER, r.authRef, nil
}

func TestLegacyRootRecoveryUsesVerifiedStartupAdmission(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.Store.WithExtraMigrations(agidstore.MigrationsFS())
		if err := d.Store.Migrate(t.Context()); err != nil {
			t.Fatalf("agent root migrations: %v", err)
		}
	})
	ctx := t.Context()
	anchor := agidstore.RootAnchor{KeyID: "legacy-root", PublicDER: []byte{1, 2, 3}, AuthRef: "signer:verified"}
	if err := agidstore.New(h.store).RegisterRootAnchor(ctx, h.tenant, anchor); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := h.store.SystemPool().Exec(context.Background(),
			`DELETE FROM agent_root_anchors WHERE tenant_id = $1 AND key_id = $2`, h.tenant, anchor.KeyID); err != nil {
			t.Errorf("remove agent root fixture: %v", err)
		}
	})
	runtime := &eventProtectionRuntime{}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		restoreEventIngressOptionWithCustody(h.store,
			func() tenantseal.Access { return publicJournalIngressAccess{} }, runtime.admissionProjector))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	reader := admissionRootReader{publicDER: anchor.PublicDER, authRef: anchor.AuthRef}
	if err := agidstore.RecoverLegacyRootAnchorEvents(ctx, h.store, log, reader); !errors.Is(err, errProjectionAdmissionNotReady) {
		t.Fatalf("legacy root recovery without startup authority: %v", err)
	}
	recoveryCtx := context.WithValue(ctx, verifiedRootRecoveryAdmissionContextKey{}, true)
	if err := agidstore.RecoverLegacyRootAnchorEvents(recoveryCtx, h.store, log, reader); err != nil {
		t.Fatalf("legacy root recovery with signer readback: %v", err)
	}
	event, found, err := log.EventByID(ctx, delegation.RootAnchorEventID(h.tenant, anchor.KeyID))
	if err != nil || !found || event.Type != delegation.TypeRootAnchorRegistered {
		t.Fatalf("legacy root source: found=%t type=%q err=%v", found, event.Type, err)
	}
}

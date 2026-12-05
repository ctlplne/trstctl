// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrets"
	"trstctl.com/trstctl/internal/store"
)

// The operator entry point recovers a quarantined tenant: the production
// append admission accepts only the host command's resolution of the exact
// marker, and the rebuild that follows drops the one failed event and clears
// the marker (C0117).
func TestResolveProjectionQuarantineRecoversTenantC0117(t *testing.T) {
	st := newServerTestStore(t)
	cfg := eventProtectionRuntimeConfigFixture(t)
	cfg.Postgres.Mode = config.PostgresExternal
	cfg.Postgres.DSN = serverTestPostgresDSN(t)
	cfg.NATS.Mode = config.NATSExternal
	cfg.NATS.URL = startBackupTestNATS(t).ClientURL()
	cfg.NATS.Replicas = 1
	cfg.NATS.AllowSingleReplica = true
	configureExternalAuditTestSigner(t, cfg)
	signer, key, err := openAuditSigningRuntime(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Close)
	deployment, err := secrets.LoadOrCreateKEK(cfg.Secrets.KEKFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(deployment.Destroy)
	core, err := newRunTenantCustodyCore(cfg, st, deployment, signer.signer)
	if err != nil {
		t.Fatal(err)
	}
	log, runtime, err := openConfiguredEventSourceWithCustody(t.Context(), cfg, st, key, true, nil, core)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	closeSource := func() {
		if !closed {
			closed = true
			_ = log.Close()
			_ = runtime.Close()
		}
	}
	t.Cleanup(closeSource)
	const tenant = "c0117a00-d2cb-4754-bd52-682e4be0cce2"
	if _, err := log.Append(t.Context(), events.Event{Type: projections.EventTenantRegistered,
		TenantID: tenant, Data: []byte(`{"name":"Quarantine recovery fixture"}`)}); err != nil {
		t.Fatal(err)
	}
	projector := projections.New(st, append(runtime.projectionOptions(), projections.WithCanonicalEventSource(log))...)
	if err := projector.ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	runtime.attachAdmissionProjector(projector)
	owner := func(id, name string) events.Event {
		wire, err := json.Marshal(projections.OwnerCreated{ID: id, Kind: "team", Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return events.Event{Type: projections.EventOwnerCreated, TenantID: tenant, Data: wire}
	}
	const keptID, failedID = "aaaaaaaa-0117-0000-0000-000000000001", "aaaaaaaa-0117-0000-0000-000000000002"
	if _, err := log.Append(t.Context(), owner(keptID, "Kept")); err != nil {
		t.Fatal(err)
	}
	failed, err := log.Append(t.Context(), owner(failedID, "Failed on replay"))
	if err != nil {
		t.Fatal(err)
	}
	// Stand in for a replay that could not project this event.
	if err := st.RecordProjectionTenantQuarantine(t.Context(), tenant, failed.Sequence, "projection_rejected"); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(t.Context(), owner("aaaaaaaa-0117-0000-0000-000000000003", "Refused")); !errors.Is(err, errProjectionTenantQuarantined) {
		t.Fatalf("ordinary event for a quarantined tenant = %v, want refusal", err)
	}
	hostCommand := events.ContextWithActor(t.Context(), events.Actor{Subject: eventspec.LocalQuarantineResolveActor})
	resolution := func(seq uint64, reason string) events.Event {
		event, err := projections.NewProjectionTenantQuarantineResolved(tenant, seq, reason, "CASE-117")
		if err != nil {
			t.Fatal(err)
		}
		return event
	}
	for name, attempt := range map[string]func() error{
		"another event": func() error {
			_, err := log.Append(hostCommand, resolution(failed.Sequence-1, "projection_rejected"))
			return err
		},
		"another reason": func() error {
			_, err := log.Append(hostCommand, resolution(failed.Sequence, "nul_text"))
			return err
		},
		"no actor": func() error {
			_, err := log.Append(t.Context(), resolution(failed.Sequence, "projection_rejected"))
			return err
		},
		"a tenant principal": func() error {
			_, err := log.Append(events.ContextWithActor(t.Context(), events.Actor{Subject: "alice", Roles: []string{"admin"}}),
				resolution(failed.Sequence, "projection_rejected"))
			return err
		},
	} {
		if err := attempt(); !errors.Is(err, errQuarantineResolutionMismatch) {
			t.Fatalf("resolution with %s = %v, want refusal", name, err)
		}
	}
	closeSource()

	if _, _, err := RunResolveProjectionQuarantine(t.Context(), cfg, tenant, "", nil); err == nil {
		t.Fatal("resolved a quarantine without a change-record reference")
	}
	resolved, n, err := RunResolveProjectionQuarantine(t.Context(), cfg, tenant, "CASE-117", nil)
	if err != nil {
		t.Fatalf("resolve projection quarantine: %v", err)
	}
	if resolved.FailedSequence != failed.Sequence || resolved.ReasonCode != "projection_rejected" || resolved.EventID == "" || n == 0 {
		t.Fatalf("resolution = %+v over %d events", resolved, n)
	}
	after, err := store.Open(t.Context(), cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(after.Close)
	if quarantined, err := after.ProjectionTenantQuarantined(t.Context(), tenant); err != nil || quarantined {
		t.Fatalf("marker after recovery = %t, %v", quarantined, err)
	}
	if err := after.RequireLiveTenantService(t.Context(), tenant); err != nil {
		t.Fatalf("recovered tenant unavailable: %v", err)
	}
	if _, err := after.GetOwner(t.Context(), tenant, keptID); err != nil {
		t.Fatalf("the tenant's other history was not projected: %v", err)
	}
	if _, err := after.GetOwner(t.Context(), tenant, failedID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("the resolved event was projected: %v", err)
	}
	again, reopened, err := openConfiguredEventSourceWithCustody(t.Context(), cfg, after, key, true, nil, core)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	t.Cleanup(func() { _ = again.Close() })
	recorded, found, err := again.EventByID(t.Context(), resolved.EventID)
	if err != nil || !found || recorded.Type != projections.EventProjectionTenantQuarantineResolved ||
		recorded.Actor == nil || recorded.Actor.Subject != eventspec.LocalQuarantineResolveActor {
		t.Fatalf("resolution audit event = %+v, found=%t, err=%v", recorded, found, err)
	}
	if _, _, err := RunResolveProjectionQuarantine(t.Context(), cfg, tenant, "CASE-118", nil); !errors.Is(err, ErrTenantNotQuarantined) {
		t.Fatalf("second resolution = %v, want no quarantine to resolve", err)
	}
}

// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
)

// replayGate is an attached projection that stops a replay at its first event,
// so a test can look at what readers see in the middle of it.
type replayGate struct {
	armed   atomic.Bool
	reached chan struct{}
}

func (*replayGate) Name() string                { return "test.replay_gate" }
func (*replayGate) Reset(context.Context) error { return nil }
func (g *replayGate) Apply(ctx context.Context, _ events.Event) error {
	if !g.armed.CompareAndSwap(true, false) {
		return nil
	}
	close(g.reached)
	<-ctx.Done()
	return ctx.Err()
}

func registryRows(t *testing.T, st *corestore.Store) int {
	t.Helper()
	var rows int
	if err := st.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM provider_tenants`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestProviderRegistryStaysReadableWhileCatchUpRefoldsIt(t *testing.T) {
	st, log, sink := isolatedProviderFixture(t)
	now := time.Now().UTC()
	for _, name := range []string{"first", "second", "third"} {
		id := CustomerID("readable-" + name)
		tenant := Tenant{ID: id, Slug: "readable-" + name, Name: name, Status: TenantActive, CreatedAt: now, UpdatedAt: now}
		if _, err := sink.Append(t.Context(), "provision-"+name, AuditTenantProvisioned, id, AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	gate := &replayGate{}
	options := append([]projections.Option{projections.WithEventProjection(gate)}, NewAuthorityRuntime(st, log).ProjectionOptions...)
	projector := projections.New(st, options...)

	// The first catch-up of a process refolds every view. Interrupt it, as a
	// request that runs out of time does.
	interrupt := func(projector *projections.Projector) {
		t.Helper()
		gate.reached = make(chan struct{})
		gate.armed.Store(true)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- projector.ProjectCatchUp(ctx, log) }()
		select {
		case <-gate.reached:
		case err := <-done:
			t.Fatalf("catch-up ended before the replay reached the gate: %v", err)
		}
		if rows := registryRows(t, st); rows != 3 {
			t.Errorf("a reader saw %d customers during the replay, want 3", rows)
		}
		cancel()
		if err := <-done; err == nil {
			t.Error("the interrupted catch-up reported success")
		}
		if rows := registryRows(t, st); rows != 3 {
			t.Errorf("the failed catch-up left %d customers, want 3", rows)
		}
	}
	interrupt(projector)
	if err := projector.ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	if rows := registryRows(t, st); rows != 3 {
		t.Fatalf("catch-up left %d customers, want 3", rows)
	}
	// A later catch-up of the same process only adds what is new.
	gate.reached = make(chan struct{})
	gate.armed.Store(true)
	if err := projector.ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatalf("a catch-up with nothing new replayed old events: %v", err)
	}
	gate.armed.Store(false)
}

// refusingErasure is an attached projection whose erasure PostgreSQL refuses for
// one customer, as a missing grant did.
type refusingErasure struct {
	tenantID string
	broken   atomic.Bool
}

func (*refusingErasure) Name() string                              { return "test.refusing_erasure" }
func (*refusingErasure) ProjectsTenantLifecycle()                  {}
func (*refusingErasure) Reset(context.Context) error               { return nil }
func (*refusingErasure) ResetTx(context.Context, pgx.Tx) error     { return nil }
func (*refusingErasure) Apply(context.Context, events.Event) error { return nil }
func (p *refusingErasure) ReplayTenantLifecycleTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	return p.ApplyTx(ctx, tx, e)
}
func (p *refusingErasure) ApplyTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	if e.Type != projections.EventTenantOffboarded || e.TenantID != p.tenantID || !p.broken.Load() {
		return nil
	}
	_, err := tx.Exec(ctx, `DELETE FROM provider_authority_projection_state_that_nobody_granted`)
	return err
}

func TestOneRefusedErasureDoesNotStopTheReadModel(t *testing.T) {
	// Its own database: the tail resumes from the stored checkpoint.
	st, log, _ := isolatedProviderFixture(t)
	ctx := events.ContextWithActor(t.Context(), events.Actor{Subject: "customer-admin", Roles: []string{"admin"}})
	leaving, staying := CustomerID("held-leaving"), CustomerID("held-staying")
	refusing := &refusingErasure{tenantID: leaving}
	options := append(NewAuthorityRuntime(st, log).ProjectionOptions, projections.WithEventProjection(refusing))
	projector := projections.New(st, options...)
	register := func(id, name string) events.Event {
		t.Helper()
		payload := []byte(`{"name":"` + name + `"}`)
		registration, err := orchestrator.ExecuteTenantRegistration(ctx, log, st, projector, orchestrator.NewIdempotency(st),
			orchestrator.TenantRegistrationCommand{TenantID: id, Name: name, IdempotencyKey: "register-" + name, RequestMaterial: payload,
				PayloadAt: func(time.Time) ([]byte, error) { return payload, nil }})
		if err != nil {
			t.Fatal(err)
		}
		return registration
	}
	registration := register(leaving, "leaving")
	refusing.broken.Store(true)
	orch := orchestrator.NewOrchestrator(log, st, nil, orchestrator.WithProjector(projector))
	command := orchestrator.TenantOffboardCommand{TenantID: leaving, RegistrationIdentity: registration.ID}
	if _, err := orch.OffboardTenant(ctx, command); err == nil {
		t.Fatal("the refused erasure reported success")
	}

	tail := projections.NewTailWorker(log, projector, nil, time.Hour)
	tailCtx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- tail.Run(tailCtx) }()
	t.Cleanup(func() {
		stop()
		if err := <-stopped; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("tail: %v", err)
		}
	})
	// Somebody else's event behind the refused one.
	data := []byte(`{"name":"staying"}`)
	if _, err := log.Append(ctx, events.Event{ID: "held-staying-registration", Type: projections.EventTenantRegistered,
		TenantID: staying, SchemaVersion: events.DefaultSchemaVersion, Data: data}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := st.GetTenant(ctx, staying); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the other customer's event never reached the read model")
		}
		time.Sleep(50 * time.Millisecond)
	}
	health, err := st.ProjectionTailHealth(ctx)
	if err != nil || health.FailedSequence != 0 {
		t.Fatalf("tail health = %+v, %v; readiness must stay true", health, err)
	}
	held, found, err := st.TenantErasureHeld(ctx, leaving)
	if err != nil || !found || held.Step != refusing.Name() {
		t.Fatalf("held erasure = %+v found=%v err=%v", held, found, err)
	}
	if err := tail.RetryHeldErasures(ctx); err == nil {
		t.Fatal("a retry with the cause still there reported success")
	}
	refusing.broken.Store(false)
	if err := tail.RetryHeldErasures(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetTenant(ctx, leaving); !corestore.IsNotFound(err) {
		t.Fatalf("the waiting erasure was not applied: %v", err)
	}
	if _, found, err := st.TenantErasureHeld(ctx, leaving); err != nil || found {
		t.Fatalf("the finished erasure still waits: found=%v err=%v", found, err)
	}
}

// elsewhere is an attached projection through which another control plane tries to work between
// the cut of a fold and the moment the fold clears the views. What it wrote there would go with
// the old rows, so a fold has to keep it out until it has ended.
type elsewhere struct{ work func() }

func (*elsewhere) Name() string                                        { return "test.elsewhere" }
func (*elsewhere) Reset(context.Context) error                         { return nil }
func (*elsewhere) Apply(context.Context, events.Event) error           { return nil }
func (*elsewhere) ApplyTx(context.Context, pgx.Tx, events.Event) error { return nil }
func (e *elsewhere) ResetTx(context.Context, pgx.Tx) error {
	if work := e.work; work != nil {
		e.work = nil
		work()
	}
	return nil
}

func TestACustomerAddedElsewhereSurvivesTheFirstFold(t *testing.T) {
	st, log, sink := isolatedProviderFixture(t)
	now := time.Now().UTC()
	provision := func(name string) error {
		id := CustomerID("elsewhere-" + name)
		tenant := Tenant{ID: id, Slug: "elsewhere-" + name, Name: name, Status: TenantActive, CreatedAt: now, UpdatedAt: now}
		_, err := sink.Append(t.Context(), "provision-"+name, AuditTenantProvisioned, id, AuthorityEvent{Tenant: &tenant, EffectiveAt: now})
		return err
	}
	if err := provision("before"); err != nil {
		t.Fatal(err)
	}
	added := make(chan error, 1)
	other := &elsewhere{work: func() {
		go func() { added <- provision("meanwhile") }()
		select {
		case err := <-added:
			added <- err
		case <-time.After(5 * time.Second): // the fold keeps others out, so this one comes after it
		}
	}}
	options := append([]projections.Option{projections.WithEventProjection(other)}, NewAuthorityRuntime(st, log).ProjectionOptions...)
	if err := projections.New(st, options...).ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	if err := <-added; err != nil {
		t.Fatal(err)
	}
	if rows := registryRows(t, st); rows != 2 {
		t.Fatalf("the registry holds %d customers, want both", rows)
	}
}

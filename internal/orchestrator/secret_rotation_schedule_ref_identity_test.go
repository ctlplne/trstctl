// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/rotationcommand"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543 / M0067: a new due edge runs under the reference identity, a due edge an
// older replica already claimed keeps its raw identity and is never run twice,
// the terminal event of each carries the matching shape, and a rebuild of a log
// that holds both reads both.
func TestSecretRotationScheduleReferenceIdentityAcrossTheUpgrade(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	projector := projections.New(st)
	tenantEvent, err := log.Append(ctx, events.Event{
		ID: events.NewID(), Type: projections.EventTenantRegistered,
		TenantID: tenantA, Data: tenantRegisteredJSON("scheduler-ref-identity"),
	})
	if err != nil {
		t.Fatalf("append tenant: %v", err)
	}
	if err := projector.Apply(ctx, tenantEvent); err != nil {
		t.Fatalf("project tenant: %v", err)
	}
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	const scheduleID = "10610610-6106-4106-8106-106106106107"
	firstDue := time.Now().UTC().Truncate(time.Microsecond).Add(-2 * time.Minute)
	schedule, err := orch.UpsertSecretRotationSchedule(ctx, tenantA, store.SecretRotationSchedule{
		ID: scheduleID, Name: "reference-identity", Provider: "connector:ci",
		Key: "rotation/ref", OldRef: "version:1", IntervalSeconds: 60,
		Enabled: true, NextRunAt: firstDue,
	})
	if err != nil {
		t.Fatalf("upsert schedule: %v", err)
	}
	authorityCtx := events.ContextWithActor(ctx, events.Actor{Subject: "secret-rotation-schedule:" + scheduleID})
	tickNumber := 0
	guard := func(context.Context, string, string, uint64) error { return nil }

	type claimed struct {
		command store.SecretRotationScheduleCommand
		tick    store.SecretRotationScheduleTick
	}
	// claim freezes the current due row in an aggregate tick and claims its child
	// under identity (nil = whatever the orchestrator resolves).
	claim := func(identity *orchestrator.SecretRotationScheduleIdentity, oldRef string) (claimed, error) {
		t.Helper()
		tickNumber++
		tickKey := fmt.Sprintf("ref-identity-tick-%d", tickNumber)
		leaseToken := fmt.Sprintf("ref-identity-child-%d", tickNumber)
		tick, state, err := st.ClaimSecretRotationScheduleTick(ctx, tenantA, tickKey,
			fmt.Sprintf("ref-identity-binding-%d", tickNumber), tenantEvent.ID, tenantEvent.Sequence,
			fmt.Sprintf("ref-identity-owner-%d", tickNumber), leaseToken, time.Minute)
		if err != nil || state != store.SecretRotationScheduleTickAcquired || tick.SnapshotCount != 1 {
			t.Fatalf("claim aggregate tick %d: tick=%+v state=%q err=%v", tickNumber, tick, state, err)
		}
		row, err := st.GetSecretRotationScheduleTickRow(ctx, tenantA, tickKey, 1)
		if err != nil {
			t.Fatalf("load due row: %v", err)
		}
		tick, err = st.StartSecretRotationScheduleTickRow(ctx, tick, tick.OwnerToken, tick.OwnerGeneration, row, leaseToken, time.Minute)
		if err != nil {
			t.Fatalf("start row: %v", err)
		}
		if identity == nil {
			resolved, err := orch.ResolveSecretRotationScheduleIdentity(ctx, tenantA, row)
			if err != nil {
				t.Fatalf("resolve identity: %v", err)
			}
			identity = &resolved
		}
		command := store.SecretRotationScheduleCommand{
			TenantID: tenantA, IdentityVersion: store.SecretRotationScheduleIdentityVersion,
			TenantRegistrationEventID: tenantEvent.ID, TenantRegistrationEventSequence: tenantEvent.Sequence,
			ScheduleID: scheduleID, RunID: identity.RunID, DueAt: row.NextRunAt,
			Provider: "connector:ci", Key: "rotation/ref", OldRef: oldRef,
			IntervalSeconds: row.IntervalSeconds, ConfigEventSequence: row.ConfigEventSequence,
			TickIdempotencyKey: tickKey, TickOrdinal: 1, CommandKey: identity.CommandKey,
			RequestBinding: "binding-" + identity.RunID, TerminalEventID: identity.TerminalEventID,
		}
		got, acquired, err := st.ClaimSecretRotationScheduleCommand(ctx, command, leaseToken, time.Minute, guard)
		if err == nil && !acquired {
			err = errors.New("not acquired: " + string(got.ClaimState))
		}
		if err == nil {
			beginScheduleRunWhenDue(t, st, got.RunID)
		}
		return claimed{command: got, tick: tick}, err
	}
	finish := func(c claimed, newRef string, at time.Time) store.SecretRotationScheduleRun {
		t.Helper()
		run, err := orch.RecordSecretRotationScheduleRun(authorityCtx, tenantA, store.SecretRotationScheduleRun{
			ScheduleID: scheduleID, RunID: c.command.RunID, Status: "queued", NewRef: newRef, RanAt: at,
			TickIdempotencyKey: c.command.TickIdempotencyKey, TickOrdinal: c.command.TickOrdinal,
			LeaseToken: c.command.LeaseToken,
		})
		if err != nil {
			t.Fatalf("record %s: %v", c.command.RunID, err)
		}
		receipt, _ := json.Marshal(map[string]any{
			"schedule_id": run.ScheduleID, "run_id": run.RunID, "due_at": run.DueAt, "status": run.Status,
			"rotation": map[string]any{"key": c.command.Key, "old_ref": c.command.OldRef, "new_ref": newRef,
				"completed": false, "queued": true, "rolled_back": false, "rollback_attempted": false, "rollback_failed": false},
			"ran_at": run.RanAt, "reconciled": false,
		})
		body := func(complete bool) []byte {
			b, _ := json.Marshal(map[string]any{"ran": 1, "scanned": 1, "runs": []json.RawMessage{receipt},
				"deferred": []json.RawMessage{}, "run_limit_reached": false, "scan_limit_reached": false,
				"complete": complete, "partial": false})
			return b
		}
		tick, err := st.CompleteSecretRotationScheduleTickRow(ctx, c.tick, c.tick.OwnerToken, c.tick.OwnerGeneration, body(false), 1, 1, nil, time.Minute)
		if err != nil {
			t.Fatalf("complete row: %v", err)
		}
		if _, err := st.FinalizeSecretRotationScheduleTick(ctx, tick, tick.OwnerToken, tick.OwnerGeneration, 200, body(true), nil); err != nil {
			t.Fatalf("finalize tick: %v", err)
		}
		return run
	}
	retained := func(eventID string) (events.Event, map[string]json.RawMessage) {
		t.Helper()
		ev, found, err := log.EventByID(ctx, eventID)
		if err != nil || !found {
			t.Fatalf("terminal event %s: found=%v err=%v", eventID, found, err)
		}
		var wire map[string]json.RawMessage
		if err := json.Unmarshal(ev.Data, &wire); err != nil {
			t.Fatal(err)
		}
		return ev, wire
	}
	number := func(wire map[string]json.RawMessage, field string) uint64 {
		var v uint64
		if err := json.Unmarshal(wire[field], &v); err != nil {
			t.Fatalf("%s on the wire: %v", field, err)
		}
		return v
	}

	// 1. A new due edge resolves to the reference identity.
	fresh, err := st.GetSecretRotationSchedule(ctx, tenantA, scheduleID)
	if err != nil {
		t.Fatal(err)
	}
	fresh.TenantRegistrationEventSequence = tenantEvent.Sequence
	identity, err := orch.ResolveSecretRotationScheduleIdentity(ctx, tenantA, fresh)
	if err != nil {
		t.Fatal(err)
	}
	legacyRunID := rotationcommand.RunID(tenantA, tenantEvent.Sequence, scheduleID, firstDue)
	if identity.Version != rotationcommand.RefEventSchemaVersion || identity.RunID == legacyRunID ||
		identity.RunID != rotationcommand.RunIDRef(tenantA, tenantEvent.Sequence, scheduleID, firstDue) {
		t.Fatalf("new due edge identity = %+v, want the reference identity (legacy run %s)", identity, legacyRunID)
	}

	// 2. An older replica claims the first due edge under the raw identity. The
	// edge keeps it: resolving again names the legacy run, and a command under
	// the reference identity for the same edge is refused (no second run).
	legacy := orchestrator.SecretRotationScheduleIdentity{
		Version: rotationcommand.EventSchemaVersion, RunID: legacyRunID,
		CommandKey: orchestrator.SecretRotationScheduleCommandKey(legacyRunID), TerminalEventID: orchestrator.SecretRotationScheduleRunEventID(legacyRunID),
	}
	first, err := claim(&legacy, "version:1")
	if err != nil {
		t.Fatalf("legacy claim: %v", err)
	}
	if again, err := orch.ResolveSecretRotationScheduleIdentity(ctx, tenantA, fresh); err != nil || again != legacy {
		t.Fatalf("in-flight raw edge resolved to %+v (%v), want its raw identity %+v", again, err, legacy)
	}
	var commands int
	count := func() int {
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM secret_rotation_schedule_commands WHERE tenant_id = $1 AND schedule_id = $2`,
				tenantA, scheduleID).Scan(&commands)
		}); err != nil {
			t.Fatal(err)
		}
		return commands
	}
	if count() != 1 {
		t.Fatalf("commands = %d, want 1", commands)
	}
	if _, _, err := st.ClaimSecretRotationScheduleCommand(ctx, store.SecretRotationScheduleCommand{
		TenantID: tenantA, IdentityVersion: store.SecretRotationScheduleIdentityVersion,
		TenantRegistrationEventID: tenantEvent.ID, TenantRegistrationEventSequence: tenantEvent.Sequence,
		ScheduleID: scheduleID, RunID: identity.RunID, DueAt: firstDue, Provider: "connector:ci", Key: "rotation/ref", OldRef: "version:1",
		IntervalSeconds: 60, ConfigEventSequence: first.command.ConfigEventSequence,
		TickIdempotencyKey: first.command.TickIdempotencyKey, TickOrdinal: 1, CommandKey: identity.CommandKey,
		RequestBinding: "binding-" + identity.RunID, TerminalEventID: identity.TerminalEventID,
	}, first.command.LeaseToken, time.Minute, guard); !errors.Is(err, store.ErrSecretRotationScheduleCommandConflict) || count() != 1 {
		t.Fatalf("a reference command for an in-flight raw due edge: err=%v commands=%d, want a conflict and no second row", err, commands)
	}

	// 3. The raw edge finishes at event version 3 with the raw positions.
	firstRun := finish(first, "version:2", time.Now().UTC())
	ev, wire := retained(legacy.TerminalEventID)
	if ev.SchemaVersion != projections.SecretRotationScheduleRanEventSchemaVersion ||
		number(wire, "tenant_registration_event_sequence") != tenantEvent.Sequence || firstRun.RunID != legacyRunID {
		t.Fatalf("raw due edge terminal: schema=%d wire=%s", ev.SchemaVersion, ev.Data)
	}
	// Once terminal, a stale snapshot of the same edge still resolves to the raw
	// identity, whose terminal command answers it: the edge is not re-run.
	if again, err := orch.ResolveSecretRotationScheduleIdentity(ctx, tenantA, fresh); err != nil || again != legacy {
		t.Fatalf("finished raw edge resolved to %+v (%v), want its raw identity", again, err)
	}

	// 4. The successor edge resolves to the reference identity and its terminal
	// event carries references only.
	second, err := claim(nil, "version:2")
	if err != nil {
		t.Fatalf("reference claim: %v", err)
	}
	wantSecond := rotationcommand.RunIDRef(tenantA, tenantEvent.Sequence, scheduleID, firstDue.Add(time.Minute))
	if second.command.RunID != wantSecond {
		t.Fatalf("successor edge run = %s, want the reference identity %s", second.command.RunID, wantSecond)
	}
	secondRun := finish(second, "version:3", time.Now().UTC())
	ev, wire = retained(orchestrator.SecretRotationScheduleRunEventID(secondRun.RunID))
	if ev.SchemaVersion != projections.SecretRotationScheduleRanRefSchemaVersion {
		t.Fatalf("reference due edge terminal schema = %d", ev.SchemaVersion)
	}
	registration, config := number(wire, "tenant_registration_event_sequence"), number(wire, "config_event_sequence")
	if registration == tenantEvent.Sequence || config == second.command.ConfigEventSequence ||
		!tenantview.IsRef(int64(registration)) || !tenantview.IsRef(int64(config)) { // #nosec G115 -- test values below 2^53 (CWE-190)
		t.Fatalf("event positions on the wire = (%d, %d), want references, not raw (%d, %d)",
			registration, config, tenantEvent.Sequence, second.command.ConfigEventSequence)
	}
	if rawRun := rotationcommand.RunID(tenantA, tenantEvent.Sequence, scheduleID, secondRun.DueAt); secondRun.RunID == rawRun {
		t.Fatal("the reference run ID equals the raw derivation")
	}
	for seq := uint64(1); seq <= 100000; seq++ {
		if rotationcommand.RunID(tenantA, seq, scheduleID, secondRun.DueAt) == secondRun.RunID {
			t.Fatalf("the raw derivation recovers sequence %d from the reference run ID", seq)
		}
	}
	if raw, ok := projections.SequenceAt(tenantA, projections.EventSecretRotationScheduleRan, ev.SchemaVersion, registration); !ok || raw != tenantEvent.Sequence {
		t.Fatalf("reference resolves to (%d, %v), want %d", raw, ok, tenantEvent.Sequence)
	}
	if _, ok := projections.SequenceAt(tenantB, projections.EventSecretRotationScheduleRan, ev.SchemaVersion, registration); ok {
		if other, _ := projections.SequenceAt(tenantB, projections.EventSecretRotationScheduleRan, ev.SchemaVersion, registration); other == tenantEvent.Sequence {
			t.Fatal("another tenant resolves the reference to the same registration")
		}
	}

	// 5. A rebuild of the mixed log (raw then reference) reaches the same state.
	before, err := st.GetSecretRotationSchedule(ctx, tenantA, scheduleID)
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Rebuild(ctx, log); err != nil {
		t.Fatalf("rebuild of the mixed-shape log: %v", err)
	}
	after, err := st.GetSecretRotationSchedule(ctx, tenantA, scheduleID)
	if err != nil || after.OldRef != "version:3" || after.LastRunID == nil || *after.LastRunID != secondRun.RunID ||
		!after.NextRunAt.Equal(before.NextRunAt) || !after.NextRunAt.Equal(firstDue.Add(2*time.Minute)) {
		t.Fatalf("mixed-shape rebuild: %+v err=%v, want the state before it %+v", after, err, before)
	}
	_ = schedule
}

// beginScheduleRunWhenDue moves the start of a claimed run to its due time, so that it stands
// for no later one.
func beginScheduleRunWhenDue(t *testing.T, st *store.Store, runID string) {
	t.Helper()
	if _, err := st.ExecSystem(t.Context(), `UPDATE secret_rotation_schedule_commands SET created_at = due_at WHERE tenant_id = $1 AND run_id = $2::uuid`, tenantA, runID); err != nil {
		t.Fatalf("begin run %s when it is due: %v", runID, err)
	}
}

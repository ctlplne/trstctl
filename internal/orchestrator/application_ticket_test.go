// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestApplicationTicketRecoversAnAppendWhoseOutboxTransactionRolledBack(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	fixture, log, closeLog, orch := openCommandWorker(t, st, tenantA)
	command := orchestrator.ApplicationTicketCommand{
		ID:            orchestrator.TicketRequestID(tenantA, "resume-sync"),
		Selection:     cbom.TicketSelection{ApplicationID: "commerce", ReviewID: "first", Action: "reopen", ScopeDigest: "sha256:" + strings.Repeat("a", 64), CaseID: "sha256:" + strings.Repeat("b", 64)},
		BindingDigest: "sha256:" + strings.Repeat("c", 64),
	}
	// This trigger belongs only to this disposable package database. It forces
	// the SQL intent to roll back after the independent event log acknowledged.
	_, err := st.SystemPool().Exec(ctx, `CREATE FUNCTION test_ticket_sync_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'ticket sync transaction fault'; END $$;
		CREATE TRIGGER test_ticket_sync_fault BEFORE INSERT ON outbox FOR EACH ROW WHEN (NEW.destination = 'application.ticket.sync') EXECUTE FUNCTION test_ticket_sync_fault()`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.SystemPool().Exec(ctx, `DROP TRIGGER IF EXISTS test_ticket_sync_fault ON outbox; DROP FUNCTION IF EXISTS test_ticket_sync_fault()`)
	})
	if err := orch.RequestApplicationTicket(ctx, tenantA, command); err == nil {
		t.Fatal("faulted SQL transaction claimed success")
	}
	if _, err := st.GetOutboxAttemptByKey(ctx, tenantA, orchestrator.DestinationApplicationTicket, command.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("rolled-back intent: %v", err)
	}
	source, found, err := log.EventByID(ctx, command.ID)
	if err != nil || !found {
		t.Fatalf("source missing: %v", err)
	}
	var retained orchestrator.ApplicationTicketCommand
	if err := json.Unmarshal(source.Data, &retained); err != nil || retained != command {
		t.Fatalf("retained command changed: %+v %v", retained, err)
	}
	if _, err := st.SystemPool().Exec(ctx, `DROP TRIGGER test_ticket_sync_fault ON outbox; DROP FUNCTION test_ticket_sync_fault()`); err != nil {
		t.Fatal(err)
	}
	closeLog()
	log, _ = fixture.Open(t)
	orch = orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	if healed, err := orch.ReconcileOutbox(ctx, log); err != nil || healed != 1 {
		t.Fatalf("reconcile healed=%d err=%v", healed, err)
	}
	if _, err := st.GetOutboxAttemptByKey(ctx, tenantA, orchestrator.DestinationApplicationTicket, command.ID); err != nil {
		t.Fatal(err)
	}
	if err := orch.RequestApplicationTicket(ctx, tenantA, command); err != nil {
		t.Fatal(err)
	}
	if healed, err := orch.ReconcileOutbox(ctx, log); err != nil || healed != 0 {
		t.Fatalf("second reconciliation healed=%d err=%v", healed, err)
	}
	changed := command
	changed.Selection.Action = "refresh"
	if err := orch.RequestApplicationTicket(ctx, tenantA, changed); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("changed command accepted: %v", err)
	}
}

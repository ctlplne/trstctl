// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
)

func TestMigrationRunEventProjectsQueuesRecoversAndIsolatesAUD40(t *testing.T) {
	st := newStore(t)
	_, log, _, orch := openCommandWorker(t, st, tenantA, tenantB)
	ctx := context.Background()
	runID := "40400000-0000-4000-8000-000000000040"
	agentID := "40400000-0000-4000-8000-000000000041"
	run, actions, err := migration.StartRun(migration.Run{ID: runID, Waves: []migration.RunWave{{
		ID: "canary", Ordinal: 1, Members: []migration.RunMember{{
			IdentityID: "identity-a",
			Binding: migration.MemberBinding{
				IssuingAuthorityID: "40400000-0000-4000-8000-000000000043",
				TargetID:           "target-a", TargetRevision: "revision-a", Connector: "nginx", Target: "edge-a",
				TargetConfig: json.RawMessage(`{"executor":"agent","required_agent_id":"` + agentID + `"}`), RequiredAgentID: agentID,
				TrustAnchorPath: "/etc/trstctl/next-root.pem", TrustAnchorPEM: []byte("public-ca-pem"),
				TrustAnchorFingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				VerifyAddress:          "127.0.0.1:443", SubjectCommonName: "edge.example.test",
				SubjectDNSNames:          []string{"edge.example.test"},
				PredecessorCertificateID: "40400000-0000-4000-8000-000000000042",
				PredecessorFingerprint:   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			},
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	eventID := orchestrator.MigrationEventID(tenantA, runID, "start")
	got, err := orch.RecordMigrationRun(ctx, tenantA, eventID, run, actions)
	if err != nil {
		t.Fatal(err)
	}
	if got.Run.Status != migration.RunRunning || got.Run.Waves[0].Phase != migration.PhaseVerifyingTrust {
		t.Fatalf("projected run = %+v", got.Run)
	}
	if _, err := st.GetMigrationRun(ctx, tenantB, runID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("tenant B read tenant A migration = %v", err)
	}

	key := "migration:" + runID + ":canary:identity-a:distribute_trust"
	var destination, requiredRole, requiredAgent string
	var payload []byte
	if err := st.SystemPool().QueryRow(ctx,
		`SELECT destination, required_agent_role, required_agent_id::text, payload
		   FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`, tenantA, key).
		Scan(&destination, &requiredRole, &requiredAgent, &payload); err != nil {
		t.Fatal(err)
	}
	if destination != relay.KindTrustDistribute || requiredRole != "host" || requiredAgent != agentID {
		t.Fatalf("trust command route = %s/%s/%s", destination, requiredRole, requiredAgent)
	}
	var intent relay.TrustDistributionIntent
	if err := json.Unmarshal(payload, &intent); err != nil || intent.RunID != runID || intent.AnchorPath == "" {
		t.Fatalf("trust intent = %+v, err=%v", intent, err)
	}

	// Model the append-won/SQL-lost crash by removing only the independent
	// outbox row. Reconciliation must reconstruct the exact-agent command from
	// the retained event snapshot.
	if _, err := st.SystemPool().Exec(ctx,
		`DELETE FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`, tenantA, key); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SystemPool().Exec(ctx,
		`UPDATE outbox_reconciliation_checkpoint SET reconciled_seq = 0 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	healed, err := orch.ReconcileOutbox(ctx, log)
	if err != nil || healed != 1 || countOutbox(t, ctx, st.SystemPool(), tenantA, key) != 1 {
		t.Fatalf("reconcile healed=%d err=%v", healed, err)
	}

	if _, err := st.SystemPool().Exec(ctx, `TRUNCATE migration_runs`); err != nil {
		t.Fatal(err)
	}
	if err := projections.New(st).Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := st.GetMigrationRun(ctx, tenantA, runID)
	if err != nil || rebuilt.Run.Status != migration.RunRunning {
		t.Fatalf("rebuilt migration = %+v, err=%v", rebuilt, err)
	}
}

func TestMigrationRunDifferentReceiptCatchesUpAppendWonProjectionLostAUD40(t *testing.T) {
	for _, recovery := range []string{"next receipt", "startup after projection"} {
		t.Run(recovery, func(t *testing.T) { recoverMigrationReceipt(t, recovery == "startup after projection") })
	}
}

func recoverMigrationReceipt(t *testing.T, projectBeforeRestart bool) {
	st := newStore(t)
	ctx := context.Background()
	source, log, closeLog, orch := openCommandWorker(t, st, tenantA, tenantB)
	runID := "40400000-0000-4000-8000-000000000050"
	run, startActions, err := migration.StartRun(migration.Run{ID: runID, Waves: []migration.RunWave{{
		ID: "canary", Ordinal: 1, Members: []migration.RunMember{{
			IdentityID: "identity-a",
			Binding: migration.MemberBinding{
				IssuingAuthorityID: "40400000-0000-4000-8000-000000000053",
				TargetID:           "target-a", TargetRevision: "revision-a", Connector: "nginx", Target: "edge-a",
				TargetConfig: json.RawMessage(`{"executor":"agent","required_agent_id":"40400000-0000-4000-8000-000000000051"}`), RequiredAgentID: "40400000-0000-4000-8000-000000000051",
				TrustAnchorPath: "/etc/trstctl/next-root.pem", TrustAnchorPEM: []byte("public-ca-pem"),
				TrustAnchorFingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				VerifyAddress:          "127.0.0.1:443", SubjectCommonName: "edge.example.test",
				SubjectDNSNames:          []string{"edge.example.test"},
				PredecessorCertificateID: "40400000-0000-4000-8000-000000000052",
				PredecessorFingerprint:   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			},
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	projected, err := orch.RecordMigrationRun(ctx, tenantA,
		orchestrator.MigrationEventID(tenantA, runID, "start"), run, startActions)
	if err != nil {
		t.Fatal(err)
	}

	// The trust receipt reaches the immutable stream, then its SQL transaction
	// disappears. The next, different receipt must first project that retained
	// transition instead of branching from the older trust gate.
	trustVerified, issueActions, err := migration.Observe(projected.Run, migration.Observation{
		WaveID: "canary", IdentityID: "identity-a", Stage: migration.StageTrust,
		Verdict: migration.VerdictVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	receiptID := orchestrator.MigrationEventID(tenantA, runID, "trust-receipt")
	issueKey := "migration:" + runID + ":canary:identity-a:issue_successor"
	// Fail only the endpoint job insert. Production admission stages the read
	// model in the writer's transaction, so this also rolls back that write.
	func() {
		if _, err := st.SystemPool().Exec(ctx, `CREATE FUNCTION test_migration_outbox_fault() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'test successor queue failure'; END $$;
		CREATE TRIGGER test_migration_outbox_fault BEFORE INSERT ON outbox FOR EACH ROW
		WHEN (NEW.destination='endpoint.renew') EXECUTE FUNCTION test_migration_outbox_fault()`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_, err := st.SystemPool().Exec(ctx, `DROP TRIGGER IF EXISTS test_migration_outbox_fault ON outbox;
			DROP FUNCTION IF EXISTS test_migration_outbox_fault()`)
			if err != nil {
				t.Error(err)
			}
		}()
		_, err = orch.UpdateMigrationRun(ctx, tenantA, runID, receiptID, func(current migration.Run) (migration.Run, []migration.Action, error) {
			return migration.Observe(current, migration.Observation{
				WaveID: "canary", IdentityID: "identity-a", Stage: migration.StageTrust, Verdict: migration.VerdictVerified,
			})
		})
		if err == nil || !strings.Contains(err.Error(), "test successor queue failure") {
			t.Fatalf("wanted the injected enqueue failure, got %v", err)
		}
	}()
	retained, found, err := log.EventByID(ctx, receiptID)
	if err != nil || !found || retained.TenantID != tenantA || retained.Type != projections.EventMigrationRunRecorded {
		t.Fatalf("missing canonical trust receipt after rollback: found=%t err=%v", found, err)
	}
	var recorded projections.MigrationRunRecorded
	if err := json.Unmarshal(retained.Data, &recorded); err != nil || !reflect.DeepEqual(recorded.Actions, issueActions) ||
		recorded.Run.ID != trustVerified.ID || len(recorded.Run.Waves) != 1 || recorded.Run.Waves[0].Phase != migration.PhaseVerifyingLive {
		t.Fatalf("retained receipt or actions changed: %v", err)
	}
	before, err := st.GetMigrationRun(ctx, tenantA, runID)
	if err != nil || before.LastEventSequence != projected.LastEventSequence || countOutbox(t, ctx, st.SystemPool(), tenantA, issueKey) != 0 {
		t.Fatalf("failed transaction persisted its projection or endpoint job: seq=%d err=%v", before.LastEventSequence, err)
	}
	if _, err := log.Append(ctx, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantB, Data: ownerCreatedJSON("40400000-0000-4000-8000-000000000054", "Unrelated owner")}); err != nil {
		t.Fatal(err)
	}
	closeLog()
	if projectBeforeRestart {
		// Build runs the installed projector (with its custody-bound digest)
		// and reconciles outbox effects before it accepts another receipt.
		d := server.Deps{Store: st}
		source.OpenForServer(t, &d)
		srv, err := server.Build(ctx, d)
		if err != nil {
			t.Fatalf("restart server after command rollback: %v", err)
		}
		t.Cleanup(func() {
			if err := srv.Shutdown(context.Background()); err != nil {
				t.Error(err)
			}
		})
		log = d.Log
		recovered, err := st.GetMigrationRun(ctx, tenantA, runID)
		if err != nil || recovered.LastEventSequence != retained.Sequence || countOutbox(t, ctx, st.SystemPool(), tenantA, issueKey) != 1 {
			t.Fatalf("startup did not recover the exact trust receipt and successor job: seq=%d err=%v", recovered.LastEventSequence, err)
		}
	} else {
		log, _ = source.Open(t)
	}
	orch = orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))

	issuedFingerprint := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	updated, err := orch.UpdateMigrationRun(ctx, tenantA, runID,
		orchestrator.MigrationEventID(tenantA, runID, "successor-issued"),
		func(current migration.Run) (migration.Run, []migration.Action, error) {
			next, err := migration.RecordSuccessorIssued(current, "canary", "identity-a", issuedFingerprint)
			return next, nil, err
		})
	if err != nil {
		t.Fatal(err)
	}
	member, ok := migration.Member(updated.Run, "canary", "identity-a")
	if !ok || updated.Run.Waves[0].Phase != migration.PhaseVerifyingLive ||
		member.Binding.SuccessorFingerprint != issuedFingerprint {
		t.Fatalf("caught-up migration = %+v", updated.Run)
	}
	if got := countOutbox(t, ctx, st.SystemPool(), tenantA, issueKey); got != 1 {
		t.Fatalf("recovered issue outbox rows = %d, want 1", got)
	}
}

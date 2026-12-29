// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// An append under a bound key-state owner starts two durable tokens before it
// publishes: the ingress start and the event's command-apply projection token.
// They are committed in one transaction (one batch with both inserts, one
// liveness probe, one COMMIT), not two, and both are visible as started when
// the publication callback begins.

func tokenRows(t *testing.T, s *store.Store, tenant, eventID string) map[string]string {
	t.Helper()
	rows, err := s.SystemPool().Query(t.Context(), `SELECT activity_kind||'/'||lane, phase
		FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1 AND event_id=$2`, tenant, eventID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, p string
		if err := rows.Scan(&k, &p); err != nil {
			t.Fatal(err)
		}
		out[k] = p
	}
	return out
}

func ownerIngress(t *testing.T, s *store.Store, tenant string, fn func(owned context.Context, tx pgx.Tx) error) error {
	t.Helper()
	return s.WithGlobalKeyStateAdmission(t.Context(), store.KeyStateShared, func(admitted context.Context) error {
		return s.WithTenant(admitted, tenant, func(tx pgx.Tx) error {
			owned, err := s.BindKeyStateOwnerTx(admitted, tx, tenant, store.KeyStateShared)
			if err != nil {
				return err
			}
			return fn(owned, tx)
		})
	})
}

// The producer can already hold the last request connection when it appends.
// The restore journal must still commit both starts before the callback and
// preserve the separate ingress and command-projection settlements.
func TestIngressWithLastRequestConnectionCommitsBothTokens(t *testing.T) {
	observer := newStore(t)
	s, err := store.Open(t.Context(), testDSN, store.WithPoolSizes(store.PoolSizes{Request: 1, Restore: 1}), store.WithAcquireTimeout(250*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tenant = "49900000-0000-4000-8000-0000000000c8"
	const eventID = "last-request-connection"
	t.Cleanup(func() {
		_, _ = observer.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.event_ingress_journal WHERE tenant_id=$1 AND event_id=$2`, tenant, eventID)
		_, _ = observer.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1 AND event_id=$2`, tenant, eventID)
	})
	checkPhases := func(ingress, projection string) {
		t.Helper()
		rows := tokenRows(t, observer, tenant, eventID)
		if len(rows) != 2 || rows["ingress/event-append"] != ingress || rows["projection/command-apply"] != projection {
			t.Fatalf("visible tokens %v; want ingress %q and projection %q", rows, ingress, projection)
		}
	}
	err = ownerIngress(t, s, tenant, func(owned context.Context, tx pgx.Tx) error {
		if err := s.WithRestoreEventIngress(owned, tenant, eventID, "tenant.registered", func(ingress context.Context) error {
			checkPhases("started", "started")
			if err := s.StageEventIngressProducer(ingress, store.EventIngressProducerCommitment{
				TenantScope: tenant, EventID: eventID, EventType: "tenant.registered",
				KeyID: "journal-test", MAC: make([]byte, 32),
			}); err != nil {
				return err
			}
			wire := strings.Repeat("a", 64)
			if err := s.StageEventIngressCandidateWire(ingress, wire); err != nil {
				return err
			}
			return s.VerifyEventIngressCanonical(ingress, wire, 7, false)
		}); err != nil {
			return err
		}
		s.WaitTrailing()
		checkPhases("terminal", "started")
		return s.SettleCommandProjectionTx(owned, tx, tenant, eventID)
	})
	if err != nil {
		t.Fatal(err)
	}
	checkPhases("terminal", "terminal")
}

func TestIngressStartCommitsIngressAndProjectionTokensInOneTransaction(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(context.Background(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tenant = "49900000-0000-4000-8000-0000000000c1"
	const eventID = "combined-start-event"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	var atCallback map[string]string
	var commitsBeforeCallback, inserts int
	err = ownerIngress(t, s, tenant, func(owned context.Context, tx pgx.Tx) error {
		tracer.take()
		tracer.takeBatched()
		if err := s.WithRestoreEventIngress(owned, tenant, eventID, "tenant.registered", func(context.Context) error {
			commitsBeforeCallback = countOf(tracer.take(), "commit")
			for _, q := range tracer.takeBatched() {
				if strings.Contains(q, "INSERT INTO trstctl_recovery.restore_activity_tokens") {
					inserts++
				}
				if q == "commit" { // the token transaction carries its own
					commitsBeforeCallback++
				}
			}
			atCallback = tokenRows(t, s, tenant, eventID)
			return nil
		}); err != nil {
			return err
		}
		return s.SettleCommandProjectionTx(owned, tx, tenant, eventID)
	})
	if err != nil {
		t.Fatal(err)
	}
	if commitsBeforeCallback != 1 || inserts != 2 {
		t.Fatalf("before the callback: %d commits and %d token inserts; want 1 commit carrying both inserts", commitsBeforeCallback, inserts)
	}
	if atCallback["ingress/event-append"] != "started" || atCallback["projection/command-apply"] != "started" {
		t.Fatalf("tokens when the callback ran = %v; want both started and committed", atCallback)
	}
	s.WaitTrailing()
	final := tokenRows(t, s, tenant, eventID)
	if final["ingress/event-append"] != "terminal" || final["projection/command-apply"] != "terminal" {
		t.Fatalf("final tokens = %v; want both terminal", final)
	}
}

// A second append of the same event under the same owner finds the projection
// token already open: it starts only its own ingress token.
func TestIngressStartDoesNotStartASecondProjectionTokenForTheSameEvent(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(context.Background(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tenant = "49900000-0000-4000-8000-0000000000c2"
	const eventID = "combined-start-retry"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	err = ownerIngress(t, s, tenant, func(owned context.Context, tx pgx.Tx) error {
		if err := s.WithRestoreEventIngress(owned, tenant, eventID, "tenant.registered", func(context.Context) error { return nil }); err != nil {
			return err
		}
		tracer.take()
		tracer.takeBatched()
		inserts := 0
		if err := s.WithRestoreEventIngress(owned, tenant, eventID, "tenant.registered", func(context.Context) error {
			for _, q := range tracer.takeBatched() {
				if strings.Contains(q, "INSERT INTO trstctl_recovery.restore_activity_tokens") {
					inserts++
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if inserts != 1 {
			t.Fatalf("second append inserted %d tokens; want only its ingress token", inserts)
		}
		return s.SettleCommandProjectionTx(owned, tx, tenant, eventID)
	})
	if err != nil {
		t.Fatal(err)
	}
	var projections int
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM trstctl_recovery.restore_activity_tokens
		WHERE tenant_id=$1 AND event_id=$2 AND activity_kind='projection'`, tenant, eventID).Scan(&projections); err != nil || projections != 1 {
		t.Fatalf("projection tokens = %d (err=%v); want exactly one", projections, err)
	}
}

// A lease session that died before the start stops it: neither token commits and
// the publication callback never runs.
func TestIngressStartOnDeadLeaseCommitsNeitherTokenAndDoesNotPublish(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000c3"
	const eventID = "combined-start-dead-lease"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	ran := false
	err := s.WithRestoreIngressSession(t.Context(), func(session context.Context) error {
		return s.WithGlobalKeyStateAdmission(session, store.KeyStateShared, func(admitted context.Context) error {
			return s.WithTenant(admitted, tenant, func(tx pgx.Tx) error {
				owned, err := s.BindKeyStateOwnerTx(admitted, tx, tenant, store.KeyStateShared)
				if err != nil {
					return err
				}
				terminateRestoreLease(t, s)
				err = s.WithRestoreEventIngress(owned, tenant, eventID, "tenant.registered", func(context.Context) error {
					ran = true
					return nil
				})
				if !errors.Is(err, store.ErrRestoreAdmissionLost) {
					t.Fatalf("start on a dead lease = %v; want ErrRestoreAdmissionLost", err)
				}
				return errors.New("roll back")
			})
		})
	})
	if err == nil {
		t.Fatal("a request whose lease died reported success")
	}
	if ran {
		t.Fatal("the append was published although its start could not commit")
	}
	if rows := tokenRows(t, s, tenant, eventID); len(rows) != 0 {
		t.Fatalf("dead-lease start left tokens %v; want none", rows)
	}
}

// With a restore marker armed the start is refused as a whole.
func TestIngressStartWithRestoreMarkerCommitsNeitherToken(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000c4"
	const eventID = "combined-start-marker"
	marker := store.RestoreMarker{
		OperationID:    "49900000-0000-4000-8000-0000000000c5",
		ArtifactSHA256: strings.Repeat("b", 64), EventCut: 11, DeploymentID: "restore-target-combined",
	}
	if err := s.BeginFullRestore(t.Context(), marker); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(),
			`DELETE FROM trstctl_recovery.restore_markers WHERE tenant_id=$1`, store.RestoreControlTenantID)
	})
	ran := false
	err := ownerIngress(t, s, tenant, func(owned context.Context, _ pgx.Tx) error {
		err := s.WithRestoreEventIngress(owned, tenant, eventID, "tenant.registered", func(context.Context) error {
			ran = true
			return nil
		})
		if !errors.Is(err, store.ErrRestoreInProgress) {
			t.Fatalf("append under a restore marker = %v; want ErrRestoreInProgress", err)
		}
		return errors.New("roll back")
	})
	if err == nil || ran {
		t.Fatalf("err=%v ran=%v; want a refused, unpublished append", err, ran)
	}
	if rows := tokenRows(t, s, tenant, eventID); len(rows) != 0 {
		t.Fatalf("marker refusal left tokens %v; want none", rows)
	}
}

// A request that dies after its publication leaves both tokens started, and a
// full restore's unresolved-activity check refuses until they are resolved.
func TestIngressFailureAfterPublishLeavesBothTokensAndBlocksRestore(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000c6"
	const eventID = "combined-start-ambiguous"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	cause := errors.New("lost after publish")
	if err := ownerIngress(t, s, tenant, func(owned context.Context, _ pgx.Tx) error {
		if err := s.WithRestoreEventIngress(owned, tenant, eventID, "tenant.registered",
			func(context.Context) error { return cause }); !errors.Is(err, cause) {
			t.Fatalf("ingress error = %v; want the callback cause", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rows := tokenRows(t, s, tenant, eventID)
	if rows["ingress/event-append"] != "started" || rows["projection/command-apply"] != "started" {
		t.Fatalf("tokens after an ambiguous failure = %v; want both started", rows)
	}
	marker := store.RestoreMarker{
		OperationID:    "49900000-0000-4000-8000-0000000000c7",
		ArtifactSHA256: strings.Repeat("c", 64), EventCut: 12, DeploymentID: "restore-target-unresolved",
	}
	if err := s.BeginFullRestore(t.Context(), marker); !errors.Is(err, store.ErrRestoreActivityUnresolved) {
		t.Fatalf("BeginFullRestore with started tokens = %v; want ErrRestoreActivityUnresolved", err)
	}
}

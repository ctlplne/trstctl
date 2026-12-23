// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// restoreAdmissionSessionKey is the session-level advisory key every restore
// activity lease holds (restore_admission.go).
const restoreAdmissionSessionKeyForTest int64 = 0x726573746f726541

// terminateRestoreLease ends the PostgreSQL backend holding the session half of
// the restore admission, as a network or server failure would.
func terminateRestoreLease(t *testing.T, s *store.Store) {
	t.Helper()
	var killed int
	//trstctl:system-query — owned integration database; terminate only the backend holding the restore-admission session lock so the test models a lost lease session.
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM (
		SELECT pg_terminate_backend(pid) FROM pg_locks
		WHERE locktype='advisory' AND granted AND objsubid=1
		AND classid=(($1::bigint>>32)&4294967295)::oid AND objid=($1::bigint&4294967295)::oid) AS k`,
		restoreAdmissionSessionKeyForTest).Scan(&killed); err != nil || killed == 0 {
		t.Fatalf("terminate restore lease: killed=%d err=%v", killed, err)
	}
}

// A restore activity's start and settlement are one round trip each, BEGIN to
// COMMIT, on the lease's own session. The COMMIT may travel with the statements
// ahead of it because none of them can write what a caller would have rolled
// back: a start is inserted only where the probe before it read no restore
// marker, and a settlement that matches no open start changes nothing. The
// session's shared admission and the operation's ownership begin with the start,
// before it can be seen, and end after the settlement. Work that only projects
// events waits for the disk with neither.
func TestRestoreActivityTokenTransactionsAreOneBatchEach(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(context.Background(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tenant = "49900000-0000-4000-8000-0000000000e1"
	for _, work := range []struct {
		kind, op string
		waits    bool
	}{
		{"maintenance", "49900000-0000-4000-8000-0000000000e2", true},
		{"worker", "49900000-0000-4000-8000-0000000000d2", false},
	} {
		check := func(label string, want ...string) {
			t.Helper()
			if !work.waits {
				want = append([]string{want[0], "synchronous_commit TO off"}, want[1:]...)
			}
			if sent := tracer.take(); !reflect.DeepEqual(sent, []string{"[batch]"}) {
				t.Fatalf("%s %s sent %q; want a single batch that carries its own commit", work.kind, label, sent)
			}
			if batched := tracer.takeBatched(); !slices.EqualFunc(batched, want, strings.Contains) {
				t.Fatalf("%s %s batched %q; want %q", work.kind, label, batched, want)
			}
		}
		tracer.take()
		tracer.takeBatched()
		err = s.WithRestoreActivity(t.Context(), tenant, work.op, work.kind, "batch-shape", func(context.Context) error {
			check("start", "begin", "pg_try_advisory_lock_shared", "pg_try_advisory_xact_lock_shared", "set_config", "restore_markers", "set_config",
				"INSERT INTO trstctl_recovery.restore_activity_tokens", "SELECT pg_advisory_lock_shared(hashtextextended('restore-activity'", "commit")
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		check("settlement", "begin", "pg_advisory_xact_lock_shared", "set_config", "UPDATE trstctl_recovery.restore_activity_tokens", "commit",
			"SELECT pg_advisory_unlock_shared(hashtextextended('restore-activity'", "SELECT pg_advisory_unlock_shared($1)")
		var phase string
		if err := s.SystemPool().QueryRow(t.Context(), `SELECT phase FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1 AND operation_id=$2`, tenant, work.op).Scan(&phase); err != nil || phase != "terminal" {
			t.Fatalf("phase=%q err=%v; want terminal", phase, err)
		}
	}
}

// A token start must not commit after its lease session died, and a settlement
// must not commit either: both run on that session, so nothing answers them.
func TestRestoreActivityTokenNeverCommitsAfterLeaseSessionLoss(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000e3"
	const outerOp = "49900000-0000-4000-8000-0000000000e4"
	const innerOp = "49900000-0000-4000-8000-0000000000e5"
	innerRan := false
	err := s.WithRestoreActivity(t.Context(), tenant, outerOp, "worker", "lease-loss", func(admitted context.Context) error {
		terminateRestoreLease(t, s)
		inner := s.WithRestoreActivity(admitted, tenant, innerOp, "worker", "lease-loss-inner", func(context.Context) error {
			innerRan = true
			return nil
		})
		if !errors.Is(inner, store.ErrRestoreAdmissionLost) {
			t.Fatalf("start on a dead lease = %v; want ErrRestoreAdmissionLost", inner)
		}
		return nil
	})
	if err == nil {
		t.Fatal("settlement on a dead lease reported success")
	}
	if innerRan {
		t.Fatal("the activity ran although its start could not commit")
	}
	var inner int
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1 AND operation_id=$2`, tenant, innerOp).Scan(&inner); err != nil || inner != 0 {
		t.Fatalf("dead-lease start committed %d rows (err=%v)", inner, err)
	}
	var phase string
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT phase FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1 AND operation_id=$2`, tenant, outerOp).Scan(&phase); err != nil || phase != "started" {
		t.Fatalf("dead-lease settlement left phase=%q err=%v; want started", phase, err)
	}
	_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
}

// With a restore marker present no activity starts, and the insert that was
// queued behind the marker probe leaves nothing behind.
func TestRestoreActivityTokenWithMarkerLeavesNoRowBehind(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000e6"
	const op = "49900000-0000-4000-8000-0000000000e7"
	marker := store.RestoreMarker{
		OperationID:    "49900000-0000-4000-8000-0000000000e8",
		ArtifactSHA256: strings.Repeat("a", 64), EventCut: 9, DeploymentID: "restore-target-batch",
	}
	if err := s.BeginFullRestore(t.Context(), marker); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(),
			`DELETE FROM trstctl_recovery.restore_markers WHERE tenant_id=$1`, store.RestoreControlTenantID)
	})
	ran := false
	err := s.WithRestoreActivity(t.Context(), tenant, op, "worker", "marker", func(context.Context) error { ran = true; return nil })
	if !errors.Is(err, store.ErrRestoreInProgress) || ran {
		t.Fatalf("activity under a marker: err=%v ran=%v; want ErrRestoreInProgress and no run", err, ran)
	}
	var n int
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a token row survived the marker: n=%d err=%v", n, err)
	}
}

// A start waits for a restore that is writing its marker, and its caller may give up
// while it waits. PostgreSQL then still carries out what it has received, so the start
// itself is not sent before the lock is free: a stopped worker leaves nothing open.
func TestRestoreActivityWaitsForTheCommitLockBeforeItStarts(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000f5"
	const restoreAdmissionCommitKey int64 = 0x726573746f726542
	count := func(op string) (rows int) {
		t.Helper()
		if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM trstctl_recovery.restore_activity_tokens
			WHERE tenant_id=$1 AND operation_id=$2`, tenant, op).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	blocker, err := s.SystemPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(t.Context(), `SELECT pg_advisory_xact_lock($1)`, restoreAdmissionCommitKey); err != nil {
		t.Fatal(err)
	}
	// waiting returns once n sessions wait for the commit lock.
	waiting := func(n int) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			var waiters int
			if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted
				AND classid=(($1::bigint>>32)&4294967295)::oid AND objid=($1::bigint&4294967295)::oid`, restoreAdmissionCommitKey).Scan(&waiters); err != nil {
				t.Fatal(err)
			}
			if waiters >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d sessions wait for the commit lock, want %d", waiters, n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	start := func(ctx context.Context, op string) <-chan error {
		done := make(chan error, 1)
		go func() {
			done <- s.WithRestoreActivity(ctx, tenant, op, "maintenance", "commit-lock", func(context.Context) error {
				if count(op) != 1 {
					t.Error("the work ran without its start on record")
				}
				return nil
			})
		}()
		return done
	}

	const givenUp, patient = "49900000-0000-4000-8000-0000000000f6", "49900000-0000-4000-8000-0000000000f7"
	stopped, stop := context.WithCancel(t.Context())
	defer stop()
	abandoned := start(stopped, givenUp)
	waiting(1)
	stop()
	if err := <-abandoned; !errors.Is(err, context.Canceled) {
		t.Fatalf("a start given up while it waited = %v, want the cancellation", err)
	}
	kept := start(t.Context(), patient)
	waiting(1)
	if err := blocker.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-kept; err != nil {
		t.Fatalf("a start that waited for the lock: %v", err)
	}
	if rows := count(givenUp); rows != 0 {
		t.Fatalf("a start given up while it waited left %d rows", rows)
	}
}

// Settling a start that is not open, because it never committed or was settled
// already, commits nothing and is reported.
func TestRestoreActivitySettlesOnlyAnOpenStart(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000f1"
	const op = "49900000-0000-4000-8000-0000000000f2"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	var settledAt, after time.Time
	read := func(at *time.Time) {
		t.Helper()
		if err := s.SystemPool().QueryRow(t.Context(), `SELECT terminal_at FROM trstctl_recovery.restore_activity_tokens
			WHERE tenant_id=$1 AND operation_id=$2 AND phase='terminal'`, tenant, op).Scan(at); err != nil {
			t.Fatal(err)
		}
	}
	err := s.WithRestoreActivity(t.Context(), tenant, op, "worker", "settled-twice", func(context.Context) error {
		if _, err := s.SystemPool().Exec(t.Context(), `UPDATE trstctl_recovery.restore_activity_tokens
			SET phase='terminal', terminal_at=now() WHERE tenant_id=$1 AND operation_id=$2`, tenant, op); err != nil {
			t.Fatal(err)
		}
		read(&settledAt)
		return nil
	})
	if !errors.Is(err, store.ErrRestoreActivityUnresolved) {
		t.Fatalf("settling a start that was already settled = %v, want ErrRestoreActivityUnresolved", err)
	}
	if read(&after); !after.Equal(settledAt) {
		t.Fatalf("the settled start changed from %s to %s", settledAt, after)
	}
}

// Settling a command projection is the owner's proof, RESET ROLE, the token update
// and the role restore in one round trip, and the transaction ends in its original
// role.
func TestSettleCommandProjectionIsOneBatchAndRestoresRole(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(context.Background(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tenant = "49900000-0000-4000-8000-0000000000e9"
	const eventID = "batched-settle"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	err = s.WithGlobalKeyStateAdmission(t.Context(), store.KeyStateShared, func(admitted context.Context) error {
		return s.WithTenant(admitted, tenant, func(tx pgx.Tx) error {
			owned, err := s.BindKeyStateOwnerTx(admitted, tx, tenant, store.KeyStateShared)
			if err != nil {
				return err
			}
			if err := s.WithRestoreEventIngress(owned, tenant, eventID, "tenant.registered", func(context.Context) error { return nil }); err != nil {
				return err
			}
			s.WaitTrailing()
			tracer.take()
			tracer.takeBatched()
			if err := s.SettleCommandProjectionTx(owned, tx, tenant, eventID); err != nil {
				return err
			}
			if sent := tracer.take(); !reflect.DeepEqual(sent, []string{"[batch]"}) {
				t.Fatalf("settlement sent %q; want one batch", sent)
			}
			want := []string{"current_setting('trstctl.key_state_owner', true), current_role, pg_try_advisory_xact_lock_shared", "current_setting('role')",
				"RESET ROLE", "UPDATE trstctl_recovery.restore_activity_tokens", "set_config('role'"}
			if batched := tracer.takeBatched(); !slices.EqualFunc(batched, want, strings.Contains) {
				t.Fatalf("settlement batched %q; want %q", batched, want)
			}
			var role string
			if err := tx.QueryRow(owned, `SELECT current_role`).Scan(&role); err != nil || role != "trstctl_app" {
				t.Fatalf("role after settlement = %q (err=%v); want trstctl_app", role, err)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var phase string
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT phase FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1 AND event_id=$2 AND lane='command-apply'`, tenant, eventID).Scan(&phase); err != nil || phase != "terminal" {
		t.Fatalf("phase=%q err=%v; want terminal", phase, err)
	}
}

// The staged receipt's delete, insert and read-back are one round trip, and a
// mismatching digest or sequence is still refused.
func TestRecordStagedProjectionReceiptIsOneBatch(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(context.Background(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	digest := []byte(strings.Repeat("d", 32))
	other := []byte(strings.Repeat("e", 32))
	err = s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		tracer.take()
		tracer.takeBatched()
		if err := s.RecordStagedProjectionEventReceiptTx(t.Context(), tx, tenantA, "batched-receipt", 7, digest); err != nil {
			return err
		}
		if sent := tracer.take(); !reflect.DeepEqual(sent, []string{"[batch]"}) {
			t.Fatalf("receipt sent %q; want one batch", sent)
		}
		got, found, err := s.StagedProjectionEventReceiptTx(t.Context(), tx, tenantA, "batched-receipt", 7)
		if err != nil || !found || string(got) != string(digest) {
			t.Fatalf("receipt not stored: found=%v err=%v", found, err)
		}
		// Same event, different digest: DO NOTHING keeps the first, so the read-back mismatches.
		if err := s.RecordStagedProjectionEventReceiptTx(t.Context(), tx, tenantA, "batched-receipt", 7, other); !errors.Is(err, store.ErrProjectionStagedEventMismatch) {
			t.Fatalf("different digest = %v; want ErrProjectionStagedEventMismatch", err)
		}
		return errors.New("roll back")
	})
	if err == nil || err.Error() != "roll back" {
		t.Fatalf("transaction = %v", err)
	}
}

func countOf(list []string, want string) int {
	n := 0
	for _, s := range list {
		if s == want {
			n++
		}
	}
	return n
}

// The owner-role projection transaction starts like a tenant transaction does:
// BEGIN, the shared backup fence and the tenant GUC are one round trip, in that
// order, and in force before the callback's first statement. No role switch.
func TestTenantProjectionTransactionSetupIsOneRoundTripInOrder(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(context.Background(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tracer.take()
	var role, tenant string
	var fenced bool
	if err := s.WithTenantProjection(t.Context(), tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT current_user, current_setting('trstctl.tenant_id'),
			EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND mode = 'ShareLock' AND granted)`).
			Scan(&role, &tenant, &fenced)
	}); err != nil {
		t.Fatal(err)
	}
	if role == "trstctl_app" || tenant != tenantA || !fenced {
		t.Fatalf("callback saw role %q, tenant %q, fence held %v; want the table owner, the tenant and the fence", role, tenant, fenced)
	}
	sent := tracer.take()
	if len(sent) < 3 {
		t.Fatalf("sent %q", sent)
	}
	setup := strings.ToLower(sent[0])
	i, j, k := strings.Index(setup, "begin"), strings.Index(setup, "pg_advisory_xact_lock_shared"), strings.Index(setup, "set_config('trstctl.tenant_id'")
	if i != 0 || j < i || k < j || strings.Contains(setup, "set local role") {
		t.Fatalf("setup %q; want BEGIN, the fence, then the tenant GUC in one query and no role switch", sent[0])
	}
	if sent[1] != "SELECT current_user, current_setting('trstctl.tenant_id'),\n\t\t\tEXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND mode = 'ShareLock' AND granted)" && !strings.HasPrefix(sent[1], "SELECT current_user") {
		t.Fatalf("second statement %q; want the callback's own", sent[1])
	}
}

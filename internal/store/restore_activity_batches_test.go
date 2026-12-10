// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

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

// A restore activity's start and settlement are one batch each: BEGIN, the
// shared commit lock, the marker probe and the insert keep their order and
// travel together; the lease session's liveness probe and COMMIT follow.
func TestRestoreActivityTokenTransactionsAreOneBatchEach(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(context.Background(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tenant = "49900000-0000-4000-8000-0000000000e1"
	const op = "49900000-0000-4000-8000-0000000000e2"
	var start, settle []string
	tracer.take()
	tracer.takeBatched()
	err = s.WithRestoreActivity(t.Context(), tenant, op, "worker", "batch-shape", func(context.Context) error {
		start = tracer.take()
		startBatched := tracer.takeBatched()
		wantStart := []string{"begin", "pg_advisory_xact_lock_shared", "set_config", "restore_markers", "set_config", "INSERT INTO trstctl_recovery.restore_activity_tokens"}
		if len(startBatched) != len(wantStart) {
			t.Fatalf("start batched %q; want %d statements", startBatched, len(wantStart))
		}
		for i, w := range wantStart {
			if !strings.Contains(startBatched[i], w) {
				t.Fatalf("start statement %d is %q; want it to contain %q", i, startBatched[i], w)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	settle = tracer.take()
	settleBatched := tracer.takeBatched()
	// lease lock release and the lease session's own statements are outside the token transactions.
	if got := countOf(start, "[batch]"); got != 1 {
		t.Fatalf("start sent %q; want exactly one batch", start)
	}
	if !containsInOrder(start, "[batch]", "SELECT 1", "commit") {
		t.Fatalf("start sent %q; want batch, liveness probe, commit in that order", start)
	}
	if !containsInOrder(settle, "[batch]", "SELECT 1", "commit") || countOf(settle, "begin") != 0 {
		t.Fatalf("settlement sent %q; want one batch, liveness probe, commit and no separate begin", settle)
	}
	wantSettle := []string{"begin", "pg_advisory_xact_lock_shared", "set_config", "UPDATE trstctl_recovery.restore_activity_tokens"}
	if len(settleBatched) < len(wantSettle) {
		t.Fatalf("settle batched %q", settleBatched)
	}
	for i, w := range wantSettle {
		if !strings.Contains(settleBatched[i], w) {
			t.Fatalf("settle statement %d is %q; want it to contain %q", i, settleBatched[i], w)
		}
	}
	var phase string
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT phase FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1 AND operation_id=$2`, tenant, op).Scan(&phase); err != nil || phase != "terminal" {
		t.Fatalf("phase=%q err=%v; want terminal", phase, err)
	}
}

// A token start must not commit after its lease session died, and a settlement
// must not commit either: the liveness probe stays the last check before COMMIT.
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

// Settling a command projection is RESET ROLE, the token update and the role
// restore in one round trip, and the transaction ends in its original role.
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
			tracer.take()
			tracer.takeBatched()
			if err := s.SettleCommandProjectionTx(owned, tx, tenant, eventID); err != nil {
				return err
			}
			sent := tracer.take()
			// The marker and the role to restore must come from the same
			// statement on the already-admitted tenant transaction.
			if !strings.Contains(strings.Join(sent, "\n"), "current_setting('trstctl.key_state_owner', true), current_role") {
				t.Fatalf("settlement did not read the owner marker and role together: %q", sent)
			}
			if len(sent) < 1 || sent[len(sent)-1] != "[batch]" {
				t.Fatalf("settlement sent %q; want it to end in one batch", sent)
			}
			batched := tracer.takeBatched()
			want := []string{"RESET ROLE", "UPDATE trstctl_recovery.restore_activity_tokens", "SET LOCAL ROLE"}
			if len(batched) != len(want) {
				t.Fatalf("batched %q; want %d statements", batched, len(want))
			}
			for i, w := range want {
				if !strings.Contains(batched[i], w) {
					t.Fatalf("statement %d is %q; want %q", i, batched[i], w)
				}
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
	_ = reflect.DeepEqual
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

// containsInOrder reports whether want appears in list as a subsequence.
func containsInOrder(list []string, want ...string) bool {
	i := 0
	for _, s := range list {
		if i < len(want) && s == want[i] {
			i++
		}
	}
	return i == len(want)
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

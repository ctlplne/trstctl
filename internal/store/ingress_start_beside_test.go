// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// restoreCommitLock is the transaction lock that a restore takes for its marker
// (restoreAdmissionCommitKey), and restoreSessionLock the one that it keeps for its run.
const (
	restoreSessionLock int64 = 0x726573746f726541
	restoreCommitLock  int64 = 0x726573746f726542
)

func ingressBeside(t *testing.T, s *store.Store, tenant, eventID string, fn func(ingress context.Context, tx pgx.Tx) error) error {
	t.Helper()
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	return ownerIngress(t, s, tenant, func(owned context.Context, tx pgx.Tx) error {
		return s.WithRestoreEventIngress(store.WithIngressStartBeside(owned), tenant, eventID, "tenant.registered", func(ingress context.Context) error {
			return fn(ingress, tx)
		})
	})
}

// Whoever publishes has waited for the durable start. A callback that has not is treated like
// one whose outcome nobody knows: its start stays open, and a restore waits for it.
func TestIngressStartIsDurableBeforeThePublication(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000a1"
	if err := ingressBeside(t, s, tenant, "waits", func(ingress context.Context, _ pgx.Tx) error {
		if err := s.IngressStarted(ingress); err != nil {
			return err
		}
		if rows := tokenRows(t, s, tenant, "waits"); rows["ingress/event-append"] != "started" || rows["projection/command-apply"] != "started" {
			t.Errorf("starts that the publication can see: %v", rows)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.WaitTrailing()
	if rows := tokenRows(t, s, tenant, "waits"); rows["ingress/event-append"] != "terminal" {
		t.Fatalf("the start of a published event reads %v", rows)
	}
	if err := ingressBeside(t, s, tenant, "does-not-wait", func(context.Context, pgx.Tx) error { return nil }); err == nil {
		t.Fatal("a publication that did not wait for its start passed")
	}
	if rows := tokenRows(t, s, tenant, "does-not-wait"); rows["ingress/event-append"] != "started" {
		t.Fatalf("the start of an unknown outcome reads %v, want it open", rows)
	}
	if err := ingressBeside(t, s, tenant, "refused", func(context.Context, pgx.Tx) error {
		return store.RestoreActivityNoEffect(errors.New("not staged"))
	}); err == nil || err.Error() != "not staged" {
		t.Fatalf("a refused staging = %v", err)
	}
	if rows := tokenRows(t, s, tenant, "refused"); rows["ingress/event-append"] != "terminal" {
		t.Fatalf("the start of a refused staging reads %v", rows)
	}
}

// The append's transaction shares a lock that a restore wants for itself. The start of the
// same append must then give up at once: if it queued behind the restore, the append would
// wait for its start, the start for the restore, and the restore for the append.
func TestIngressStartGivesUpWhileARestoreBegins(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000a2"
	for name, lock := range map[string]int64{"the restore runs": restoreSessionLock, "the restore writes its marker": restoreCommitLock} {
		t.Run(name, func(t *testing.T) {
			restore, err := s.SystemPool().Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer restore.Release()
			if _, err := restore.Exec(t.Context(), `SELECT pg_advisory_lock($1)`, lock); err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = restore.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, lock) }()
			began := time.Now()
			var started error
			err = ingressBeside(t, s, tenant, "during-"+name, func(ingress context.Context, _ pgx.Tx) error {
				started = s.IngressStarted(ingress)
				return started
			})
			if !errors.Is(err, store.ErrRestoreInProgress) || !errors.Is(started, store.ErrRestoreInProgress) {
				t.Fatalf("append = %v, its start = %v; want both to name the restore", err, started)
			}
			if waited := time.Since(began); waited > 5*time.Second {
				t.Fatalf("the append waited %s for the restore", waited)
			}
			if rows := tokenRows(t, s, tenant, "during-"+name); len(rows) != 0 {
				t.Fatalf("a refused start left %v", rows)
			}
		})
	}
}

// An activity that appends events lends them its session. Each of them is settled when it is
// over, and not when the session ends: a change of a tenant's keys looks for open appends
// while it is itself under way.
func TestAnAppendInsideAnotherActivityIsSettledAtOnce(t *testing.T) {
	s := newStore(t)
	const tenant, change = "49900000-0000-4000-8000-0000000000a7", "a7770000-0000-4000-8000-000000009651"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	if err := s.WithRestoreActivity(t.Context(), tenant, change, "maintenance", "tenant-domain-migrate", func(changing context.Context) error {
		for i, operation := range []string{"a7770000-0000-4000-8000-000000009652", "a7770000-0000-4000-8000-000000009653"} {
			if err := s.WithRestoreActivity(changing, tenant, operation, "ingress", "event-append", func(context.Context) error { return nil }); err != nil {
				return err
			}
			var open int
			if err := s.SystemPool().QueryRow(changing, `SELECT count(*) FROM trstctl_recovery.restore_activity_tokens
				WHERE tenant_id=$1 AND phase='started' AND activity_kind='ingress'`, tenant).Scan(&open); err != nil {
				return err
			}
			if open != 0 {
				t.Errorf("after append %d, %d appends read open", i+1, open)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

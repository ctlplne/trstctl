// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// An open start is abandoned exactly when its owner is gone: not while the work runs,
// but as soon as its session ends or the work returns without a proven outcome. It is
// then settled once, by whoever has the evidence.
func TestAnOpenStartIsAbandonedWithItsOwner(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000b1"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	abandoned := func() map[string]store.AbandonedActivity {
		t.Helper()
		found, err := s.AbandonedActivities(t.Context(), tenant, 0)
		if err != nil {
			t.Fatal(err)
		}
		byOperation := map[string]store.AbandonedActivity{}
		for _, activity := range found {
			byOperation[activity.OperationID] = activity
		}
		return byOperation
	}
	settle := func(operation string) int64 {
		t.Helper()
		n, err := s.SettleAbandonedActivities(t.Context(), tenant, []string{operation})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	const outer, nested, ambiguous, settled = "49900000-0000-4000-8000-0000000000c1", "49900000-0000-4000-8000-0000000000c2",
		"49900000-0000-4000-8000-0000000000c3", "49900000-0000-4000-8000-0000000000c4"
	err := s.WithRestoreActivity(t.Context(), tenant, outer, "maintenance", "outer", func(admitted context.Context) error {
		if err := s.WithRestoreActivity(admitted, tenant, settled, "maintenance", "nested", func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		unknown := errors.New("the outcome is unknown")
		if err := s.WithRestoreActivity(admitted, tenant, ambiguous, "maintenance", "nested", func(context.Context) error { return unknown }); !errors.Is(err, unknown) {
			t.Fatal(err)
		}
		return s.WithRestoreActivity(admitted, tenant, nested, "maintenance", "nested", func(context.Context) error {
			if got := abandoned(); len(got) != 1 || got[ambiguous].Lane != "nested" {
				t.Errorf("while the work runs, %+v are abandoned; want only the one that ended without an outcome", got)
			}
			if n := settle(nested); n != 0 {
				t.Errorf("a start with an owner was settled for it")
			}
			terminateRestoreLease(t, s)
			return nil
		})
	})
	if err == nil {
		t.Fatal("work whose session ended reported success")
	}
	got := abandoned()
	if len(got) != 3 || got[outer].Lane != "outer" || got[nested].Lane != "nested" {
		t.Fatalf("after the session ended, %+v are abandoned; want the outer, the nested and the ambiguous work", got)
	}
	// The nested work has run again since the ambiguous one only if a later start of the
	// same lane was settled.
	if got[ambiguous].Superseded {
		t.Error("work is superseded by a later start that nobody settled")
	}
	if n := settle(nested); n != 1 {
		t.Fatalf("settled %d starts, want 1", n)
	}
	if n := settle(nested); n != 0 {
		t.Fatalf("settled the same start again")
	}
	if got := abandoned(); len(got) != 2 || !got[ambiguous].Superseded || got[outer].Superseded {
		t.Fatalf("%+v are abandoned; want the ambiguous work, superseded, and the outer, not", got)
	}
}

// A tenant's keys can be changed again after a crash: neither an operation that was
// settled from evidence nor the change that died part way stops it.
func TestSettledStartsAreRemovedAfterAWhile(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000b2"
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	if _, err := s.SystemPool().Exec(t.Context(), `INSERT INTO trstctl_recovery.restore_activity_tokens
		(tenant_id,operation_id,activity_kind,lane,phase,started_at,terminal_at)
		SELECT $1::uuid, gen_random_uuid(), 'worker', 'old', 'terminal', now()-interval '3 hours', now()-interval '2 hours' FROM generate_series(1,5)
		UNION ALL SELECT $1::uuid, gen_random_uuid(), 'worker', 'recent', 'terminal', now(), now()
		UNION ALL SELECT $1::uuid, gen_random_uuid(), 'worker', 'open', 'started', now()-interval '3 hours', NULL`, tenant); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{3, 2, 0} {
		if n, err := s.PruneSettledActivities(t.Context(), tenant, time.Hour, 3); err != nil || n != want {
			t.Fatalf("removed %d settled starts (%v), want %d", n, err, want)
		}
	}
	var lanes string
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT string_agg(lane, ',' ORDER BY lane) FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant).Scan(&lanes); err != nil || lanes != "open,recent" {
		t.Fatalf("left %q (%v); want the open start and the recent one", lanes, err)
	}
}

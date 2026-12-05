// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A restore takes the key-state admission on a lock-pool session and then the
// projection lock. With a one-connection lock pool the projection lock waited
// forever for a second session, and the control plane never finished booting.
// The projection lock now stacks on the admission's own session; both locks
// still exclude another replica, and neither outlives its scope.
func TestProjectionLockStacksOnTheKeyStateAdmissionSession(t *testing.T) {
	_ = newStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	open := func() *store.Store {
		t.Helper()
		s, err := store.Open(ctx, testDSN, store.WithPoolSizes(store.PoolSizes{Lock: 1}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	s, other := open(), open()
	for _, mode := range []store.KeyStateAdmissionMode{store.KeyStateShared, store.KeyStateExclusive} {
		bounded, cancelBounded := context.WithTimeout(ctx, 3*time.Second)
		err := s.WithGlobalKeyStateAdmission(bounded, mode, func(admitted context.Context) error {
			return s.WithProjectionLock(admitted, func(locked context.Context) error {
				// While both are held, another replica gets neither the
				// projection lock nor an exclusive admission.
				probe, cancelProbe := context.WithTimeout(ctx, 300*time.Millisecond)
				defer cancelProbe()
				if err := other.WithProjectionLock(probe, func(context.Context) error { return nil }); err == nil {
					t.Error("another replica took the projection lock while it was held")
				}
				probe2, cancelProbe2 := context.WithTimeout(ctx, 300*time.Millisecond)
				defer cancelProbe2()
				if err := other.WithGlobalKeyStateAdmission(probe2, store.KeyStateExclusive, func(context.Context) error { return nil }); err == nil {
					t.Error("another replica took an exclusive key-state admission while one was held")
				}
				// The admission's checks still run on the shared session, also
				// from inside a borrow that holds it across its callback.
				if err := commitUnderAdmission(s, locked, mode); err != nil {
					return err
				}
				return s.WithTenantEventProtection(locked, tenantA, func(guarded context.Context) error {
					return commitUnderAdmission(s, guarded, mode)
				})
			})
		})
		cancelBounded()
		if err != nil {
			t.Fatalf("%v admission: projection lock under it: %v", mode, err)
		}
		// Both locks are gone once their scopes end.
		after, cancelAfter := context.WithTimeout(ctx, 3*time.Second)
		if err := other.WithGlobalKeyStateAdmission(after, store.KeyStateExclusive, func(admitted context.Context) error {
			return other.WithProjectionLock(admitted, func(context.Context) error { return nil })
		}); err != nil {
			t.Fatalf("%v admission: a lock outlived its scope: %v", mode, err)
		}
		cancelAfter()
	}
}

func commitUnderAdmission(s *store.Store, ctx context.Context, mode store.KeyStateAdmissionMode) error {
	return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.LockGlobalKeyStateCommitTx(ctx, tx, mode); err != nil {
			return err
		}
		return s.AssertGlobalKeyStateAdmissionAlive(ctx)
	})
}

// A tenant request parks its one lock-pool session in the service fence. Its
// shared key-state admission stacks on that session instead of waiting for a
// second lock-pool connection; with a one-connection pool that wait never
// ended (a static secret rotation request hung). The stacked lock still
// excludes an exclusive admission elsewhere and is gone with its scope.
func TestSharedKeyStateAdmissionStacksOnTheTenantServiceSession(t *testing.T) {
	_ = newStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	open := func() *store.Store {
		t.Helper()
		s, err := store.Open(ctx, testDSN, store.WithPoolSizes(store.PoolSizes{Lock: 1}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	s, other := open(), open()
	work, release, err := s.BeginTenantService(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	nested, cancelNested := context.WithTimeout(work, 3*time.Second)
	defer cancelNested()
	err = s.WithGlobalKeyStateAdmission(nested, store.KeyStateShared, func(admitted context.Context) error {
		probe, cancelProbe := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancelProbe()
		if err := other.WithGlobalKeyStateAdmission(probe, store.KeyStateExclusive, func(context.Context) error { return nil }); err == nil {
			t.Error("another replica took an exclusive admission over the stacked shared one")
		}
		if err := commitUnderAdmission(s, admitted, store.KeyStateShared); err != nil {
			return err
		}
		return s.WithProjectionLock(admitted, func(locked context.Context) error {
			if err := commitUnderAdmission(s, locked, store.KeyStateShared); err != nil {
				return err
			}
			return s.WithTenantEventProtection(locked, tenantA, func(guarded context.Context) error {
				return commitUnderAdmission(s, guarded, store.KeyStateShared)
			})
		})
	})
	if err != nil {
		t.Fatalf("shared admission under the tenant service session: %v", err)
	}
	release()
	after, cancelAfter := context.WithTimeout(ctx, 3*time.Second)
	defer cancelAfter()
	if err := other.WithGlobalKeyStateAdmission(after, store.KeyStateExclusive, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("the stacked shared admission outlived its scope: %v", err)
	}
}

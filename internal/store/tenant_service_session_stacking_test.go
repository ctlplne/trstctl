// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A tenant command parks one lock-pool session in its service fence. With
// every lock-pool connection parked that way, the command that wins the
// projection lock must still finish: its shared key-domain and key-state
// admissions stack on the session it already holds instead of waiting for
// another lock-pool connection. A one-connection lock pool is the smallest
// form of that convoy; before the fix each nested acquire waited out ctx.
func TestTenantServiceSessionCarriesNestedSharedLocks(t *testing.T) {
	_ = newStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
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
	s := open()
	work, release, err := s.BeginTenantService(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	nested, cancelNested := context.WithTimeout(work, 3*time.Second)
	defer cancelNested()
	if err := s.WithTenantKeyDomainShared(nested, tenantA, func(*store.TenantKeyDomain) error { return nil }); err != nil {
		t.Fatalf("shared key-domain fence under the service session: %v", err)
	}
	err = s.WithProjectionLock(nested, func(locked context.Context) error {
		return s.WithGlobalKeyStateAdmission(locked, store.KeyStateShared, func(admitted context.Context) error {
			if err := s.WithGlobalKeyStateAdmission(admitted, store.KeyStateExclusive, func(context.Context) error {
				t.Fatal("stacked shared admission upgraded to exclusive")
				return nil
			}); err == nil {
				t.Fatal("stacked shared admission accepted an exclusive nested request")
			}
			if err := s.WithTenantKeyDomainShared(admitted, tenantA, func(*store.TenantKeyDomain) error { return nil }); err != nil {
				return err
			}
			return s.WithTenant(admitted, tenantA, func(tx pgx.Tx) error {
				if err := s.LockGlobalKeyStateCommitTx(admitted, tx, store.KeyStateShared); err != nil {
					return err
				}
				return s.AssertGlobalKeyStateAdmissionAlive(admitted)
			})
		})
	})
	if err != nil {
		t.Fatalf("projection holder could not take its nested shared admissions: %v", err)
	}
	release()

	// Nothing stacked on the session outlives its scope: another replica takes
	// both exclusive locks at once.
	other := open()
	exclusive, cancelExclusive := context.WithTimeout(ctx, 3*time.Second)
	defer cancelExclusive()
	if err := other.WithGlobalKeyStateAdmission(exclusive, store.KeyStateExclusive, func(admitted context.Context) error {
		return other.WithTenant(admitted, tenantA, func(tx pgx.Tx) error {
			return other.LockTenantKeyDomainExclusiveTx(admitted, tx, tenantA)
		})
	}); err != nil {
		t.Fatalf("a stacked shared lock leaked past its scope: %v", err)
	}
}

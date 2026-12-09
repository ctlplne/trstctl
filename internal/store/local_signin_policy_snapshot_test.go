// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

// A catch-up worker can observe an older disable after a newer policy was
// already projected inline. The policy and its last disable each have an order.
func TestLocalSigninPolicyPreservesRevocationAcrossLateProjectionAndRestore(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	seedTwoTenants(t, s)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for _, ev := range []struct {
			id      string
			seq     uint64
			enabled bool
		}{
			{"first-disable", 20, false}, {"restore-access", 70, true}, {"second-disable", 60, false}, {"old-retry", 10, false},
		} {
			if err := s.ApplyLocalSigninPolicyTx(ctx, tx, tenantA, ev.id, ev.seq, ev.enabled); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		a, err := s.LocalSigninPolicyFor(ctx, tenantA)
		if err != nil || !a.Enabled || a.LastDisabledID != "second-disable" {
			t.Fatalf("policy lost the latest disable receipt: %+v err=%v", a, err)
		}
		b, err := s.LocalSigninPolicyFor(ctx, tenantB)
		if err != nil || !b.Enabled || b.LastDisabledID != "" {
			t.Fatalf("neighbor policy = %+v err=%v", b, err)
		}
	}
	check()
	if count, err := s.WriteReadModelSnapshots(ctx); err != nil || count != 2 {
		t.Fatalf("snapshots=%d err=%v", count, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		// A populated restore must replace the newer row with the captured policy.
		return s.ApplyLocalSigninPolicyTx(ctx, tx, tenantA, "after-snapshot", 100, false)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestNewStoreStartsWithoutAnEarlierFixturesSetupPolicy(t *testing.T) {
	first := newStore(t)
	ctx := t.Context()
	seedTwoTenants(t, first)
	if err := first.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := first.ApplyTenantRenamedTx(ctx, tx, tenantA, "Previous fixture"); err != nil {
			return err
		}
		return first.ApplyLocalSigninPolicyTx(ctx, tx, tenantA, "previous-fixture", 14, false)
	}); err != nil {
		t.Fatal(err)
	}
	next := newStore(t)
	seedTwoTenants(t, next)
	settings, err := next.TenantSetupChecklistFor(ctx, tenantA)
	if err != nil || settings.OrganizationNamed {
		t.Fatalf("fresh fixture tenant name = %+v, %v", settings, err)
	}
	policy, err := next.LocalSigninPolicyFor(ctx, tenantA)
	if err != nil || !policy.Enabled || policy.LastDisabledID != "" {
		t.Fatalf("fresh fixture local sign-in = %+v, %v", policy, err)
	}
}

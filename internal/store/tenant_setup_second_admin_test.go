// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The setup checklist asks for a second administrator only while independent approvals are
// not arranged: not after the tenant chose single-operator mode, and not once two active
// members can administer or approve, whatever their role is called.
func TestSetupChecklistSecondAdministrator(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	n := 0
	member := func(status string, roles ...string) {
		t.Helper()
		n++
		now := time.Now()
		m := store.TenantMember{TenantID: tenantA, Subject: fmt.Sprintf("person-%d@example.test", n), Roles: roles, CreatedAt: now, UpdatedAt: now}
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := s.ApplyTenantMemberUpsertedTx(ctx, tx, m); err != nil || status != "offboarded" {
				return err
			}
			m.OffboardedAt, m.OffboardedBy = &now, "admin@example.test"
			return s.ApplyTenantMemberOffboardedTx(ctx, tx, m)
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, want bool) {
		t.Helper()
		facts, err := s.TenantSetupChecklistFor(ctx, tenantA)
		if err != nil || facts.SecondAdministrator != want {
			t.Fatalf("%s: second administrator = %v, %v; want %v", step, facts.SecondAdministrator, err, want)
		}
	}
	check("nobody", false)
	member("active", "admin")
	check("one administrator", false)
	member("active", "viewer")
	member("active", "auditor", "viewer")
	member("active", "ra-officer")
	member("offboarded", "operator")
	check("one administrator, observers, an officer and a person who left", false)
	member("active", "operator")
	check("an administrator and an operator", true)

	other := newStore(t)
	seedTwoTenants(t, other)
	if err := other.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := other.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: "me@example.test", Roles: []string{"admin"}, Status: "active", CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
			return err
		}
		return other.ApplySingleOperatorSetTx(ctx, tx, store.SingleOperatorPolicy{TenantID: tenantA, Enabled: true, SetBy: "me@example.test", SetAt: time.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	if facts, err := other.TenantSetupChecklistFor(ctx, tenantA); err != nil || !facts.SecondAdministrator {
		t.Fatalf("single-operator mode: second administrator = %v, %v; want true", facts.SecondAdministrator, err)
	}
}

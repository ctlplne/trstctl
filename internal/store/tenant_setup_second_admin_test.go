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

// A person who signs in through an identity provider has no member record. Their last
// sign-in counts as a second administrator when a group rule gave them an administering
// role, and does not once an administrator removed their access.
func TestSetupChecklistCountsPeopleWhoSignedInThroughAProvider(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	// An earlier test may have left the single-operator setting of this tenant behind.
	if _, err := s.SystemPool().Exec(ctx, `TRUNCATE tenant_single_operator`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var sequence uint64
	signIn := func(subject, from string, roles ...string) {
		t.Helper()
		sequence++
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplySSOSignInTx(ctx, tx, tenantA, "ref-"+subject, subject, "", subject+"@example.test", "oidc", roles, from, now, sequence)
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
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: "local-admin", Roles: []string{"admin"}, Status: "active", CreatedAt: now, UpdatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	check("one local administrator", false)
	signIn("viewer-1", "group_rule", "viewer")
	check("a person with an observer role", false)
	signIn("admin-2", "group_rule", "admin")
	check("a person whose group rule gave the administrator role", true)

	// The same person listed twice does not count twice.
	other := newStore(t)
	seedTwoTenants(t, other)
	if _, err := other.SystemPool().Exec(ctx, `TRUNCATE tenant_single_operator`); err != nil {
		t.Fatal(err)
	}
	if err := other.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return other.ApplySSOSignInTx(ctx, tx, tenantA, "ref-x", "x", "", "", "oidc", []string{"admin"}, "group_rule", now, 1)
	}); err != nil {
		t.Fatal(err)
	}
	if facts, err := other.TenantSetupChecklistFor(ctx, tenantA); err != nil || facts.SecondAdministrator {
		t.Fatalf("one person alone: second administrator = %v, %v; want false", facts.SecondAdministrator, err)
	}
}

func TestSSOPeopleListKeepsTheLastSignInAndPages(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	base := time.Now().UTC().Truncate(time.Second)
	apply := func(subject, name string, at time.Time, sequence uint64, roles ...string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplySSOSignInTx(ctx, tx, tenantA, "ref-"+subject, subject, name, "", "oidc", roles, "group_rule", at, sequence)
		}); err != nil {
			t.Fatal(err)
		}
	}
	apply("a", "First", base.Add(-3*time.Hour), 1, "viewer")
	apply("b", "Second", base.Add(-2*time.Hour), 2, "viewer")
	apply("c", "Third", base.Add(-time.Hour), 3, "viewer")
	apply("a", "First again", base, 4, "admin")
	apply("b", "stale replay", base.Add(-5*time.Hour), 2, "viewer")

	page, err := s.ListSSOPeople(ctx, tenantA, time.Time{}, "", 2)
	if err != nil || len(page) != 2 || page[0].Subject != "a" || page[0].DisplayName != "First again" || page[0].Roles[0] != "admin" || page[1].Subject != "c" {
		t.Fatalf("first page = %+v, %v", page, err)
	}
	rest, err := s.ListSSOPeople(ctx, tenantA, page[1].LastSignedInAt, page[1].Subject, 2)
	if err != nil || len(rest) != 1 || rest[0].Subject != "b" || rest[0].DisplayName != "Second" {
		t.Fatalf("second page = %+v, %v (an older event must not replace a newer one)", rest, err)
	}
	if page[0].FirstSignedInAt.After(base.Add(-3 * time.Hour)) {
		t.Fatalf("first sign-in moved to %s", page[0].FirstSignedInAt)
	}
	other, err := s.ListSSOPeople(ctx, tenantB, time.Time{}, "", 10)
	if err != nil || len(other) != 0 {
		t.Fatalf("another organization sees %+v, %v", other, err)
	}
}

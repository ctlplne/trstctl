// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// resetSingleOperatorRows clears the setting and the roles that other tests of the shared
// database leave behind, before and after this test.
func resetSingleOperatorRows(t *testing.T, st *store.Store) {
	t.Helper()
	wipe := func() {
		if _, err := st.SystemPool().Exec(context.Background(), `TRUNCATE tenant_single_operator, tenant_custom_roles`); err != nil {
			t.Fatal(err)
		}
	}
	wipe()
	t.Cleanup(wipe)
}

// A second person ends the only administrator's standing for the kinds of request that person
// can decide, and for no other kind: an administrator who invites a developer, or somebody
// who approves privileged access alone, can still approve everything else alone.
func TestSingleOperatorStandingIsDecidedPerKindOfRequest(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	resetSingleOperatorRows(t, st)
	now := time.Now().UTC()
	var sequence uint64
	apply := func(change func(tx pgx.Tx, sequence uint64) error) {
		t.Helper()
		sequence++
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return change(tx, sequence) }); err != nil {
			t.Fatal(err)
		}
	}
	role := func(name string, permissions ...string) {
		apply(func(tx pgx.Tx, seq uint64) error {
			return st.ApplyTenantCustomRoleUpsertedTx(ctx, tx, store.TenantCustomRole{TenantID: tenantA, Name: name, Permissions: permissions, UpdatedAt: now, EventSequence: seq})
		})
	}
	member := func(subject string, roles ...string) store.TenantMember {
		m := store.TenantMember{TenantID: tenantA, Subject: subject, Roles: roles, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now}
		apply(func(tx pgx.Tx, seq uint64) error {
			m.EventSequence = seq
			return st.ApplyTenantMemberUpsertedTx(ctx, tx, m)
		})
		return m
	}
	offboard := func(m store.TenantMember) {
		m.Status = "offboarded"
		apply(func(tx pgx.Tx, seq uint64) error {
			m.EventSequence = seq
			return st.ApplyTenantMemberOffboardedTx(ctx, tx, m)
		})
	}
	signIn := func(subject string, roles ...string) {
		apply(func(tx pgx.Tx, seq uint64) error {
			return st.ApplySSOSignInTx(ctx, tx, tenantA, "ref-"+subject, subject, subject, "", "oidc", roles, "group_rule", now, seq)
		})
	}
	apply(func(tx pgx.Tx, seq uint64) error {
		return st.ApplySingleOperatorSetTx(ctx, tx, store.SingleOperatorPolicy{TenantID: tenantA, Enabled: true, SetBy: "ana", SetAt: now})
	})
	member("ana", "admin")

	// blocked reads the kinds for which ana no longer stands alone.
	blocked := func() []authz.ApprovalKind {
		t.Helper()
		var out []authz.ApprovalKind
		for _, kind := range authz.ApprovalKinds() {
			alone, err := st.SingleOperatorStanding(ctx, tenantA, "ana", kind)
			if err != nil {
				t.Fatal(err)
			}
			if !alone {
				out = append(out, kind)
			}
		}
		return out
	}
	check := func(who string, want ...authz.ApprovalKind) {
		t.Helper()
		got := blocked()
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: ana may not approve alone: %v; want %v", who, got, want)
		}
	}
	check("nobody else")

	extra := member("second")
	for _, c := range []struct {
		who   string
		roles []string
		want  []authz.ApprovalKind
	}{
		{"a viewer", []string{"viewer"}, nil},
		{"an auditor", []string{"auditor"}, nil},
		{"a registration officer", []string{"ra-officer"}, []authz.ApprovalKind{authz.ApprovalProfiles}},
		{"a secrets developer", []string{"secrets-developer"}, []authz.ApprovalKind{authz.ApprovalSecrets}},
		{"a secrets reader", []string{"secrets-reader"}, nil},
		{"a machine role that only asks", []string{"mcp"}, nil},
		{"an operator", []string{"operator"}, []authz.ApprovalKind{authz.ApprovalCertificates, authz.ApprovalCodeSigning, authz.ApprovalProfiles,
			authz.ApprovalCACeremonies, authz.ApprovalSecrets, authz.ApprovalManagedKeys, authz.ApprovalPrivilegedAccess,
			authz.ApprovalAccessChanges, authz.ApprovalAccessBundles, authz.ApprovalAccessReviews,
			authz.ApprovalPolicyRules, authz.ApprovalPrivacyErasure}},
		{"another administrator", []string{"admin"}, authz.ApprovalKinds()},
		{"a role that nobody defines", []string{"role-nobody-defines"}, authz.ApprovalKinds()},
		{"a custom role that only reads", []string{"reads"}, nil},
		{"a custom role that only approves privileged access", []string{"pam-approver"}, []authz.ApprovalKind{authz.ApprovalPrivilegedAccess}},
		{"a custom role that only approves managed keys", []string{"key-approver"}, []authz.ApprovalKind{authz.ApprovalManagedKeys}},
		{"a custom role that only issues certificates", []string{"issuer"}, []authz.ApprovalKind{authz.ApprovalCertificates, authz.ApprovalCodeSigning}},
		{"a custom role that only asks for certificates", []string{"asker"}, nil},
	} {
		role("reads", "certs:read", "audit:read")
		role("pam-approver", "access:approve", "access:read")
		role("key-approver", "keys:approve")
		role("issuer", "certs:issue")
		role("asker", "certs:request", "certs:read")
		extra.Roles = c.roles
		apply(func(tx pgx.Tx, seq uint64) error {
			extra.EventSequence = seq
			return st.ApplyTenantMemberUpsertedTx(ctx, tx, extra)
		})
		check(c.who, c.want...)
	}

	offboard(extra)
	check("a second administrator who left")

	// A person from an identity provider counts by the role the provider gave them, unless
	// a member record names their role or offboards them.
	signIn("idp-viewer", "viewer")
	check("a person from an identity provider who only looks")
	signIn("idp-dev", "secrets-developer")
	check("a person from an identity provider with the secrets developer role", authz.ApprovalSecrets)
	offboard(member("idp-dev", "secrets-developer"))
	check("the same person once offboarded")
}

// Somebody who holds the right but is the requester under another name is not another person.
func TestSingleOperatorStandingIgnoresTheRequesterUnderAnotherName(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	resetSingleOperatorRows(t, st)
	now := time.Now().UTC()
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := st.ApplySingleOperatorSetTx(ctx, tx, store.SingleOperatorPolicy{TenantID: tenantA, Enabled: true, SetBy: "ana", SetAt: now}); err != nil {
			return err
		}
		return st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: "ANA", Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	if alone, err := st.SingleOperatorStanding(ctx, tenantA, "ana", authz.ApprovalCertificates); err != nil || !alone {
		t.Fatalf("standing of ana with only ANA holding the right = %v, %v; want true", alone, err)
	}

	// More names of the same person never hide somebody else who comes after them.
	sequence := uint64(1)
	for _, subject := range []string{"ANa", "Ana", "aNA", "aNa", "anA", "zoe"} {
		sequence++
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: subject, Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: sequence})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if alone, err := st.SingleOperatorStanding(ctx, tenantA, "ana", authz.ApprovalCertificates); err != nil || alone {
		t.Fatalf("standing of ana while zoe holds the right = %v, %v; want false", alone, err)
	}
	standings, err := st.SingleOperatorStandings(ctx, tenantA, "ana")
	if err != nil || len(standings) != len(authz.ApprovalKinds()) {
		t.Fatalf("standings = %+v, %v; want every kind", standings, err)
	}
	for _, standing := range standings {
		if standing.Alone || !slices.Equal(standing.Others, []string{"zoe"}) {
			t.Errorf("%s: alone %v, others %v; want zoe alone as the other", standing.Kind, standing.Alone, standing.Others)
		}
	}
}

// A kind that the table does not know has no right, so nobody stands alone for it.
func TestSingleOperatorStandingNeedsAKindWithARight(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	resetSingleOperatorRows(t, st)
	now := time.Now().UTC()
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return st.ApplySingleOperatorSetTx(ctx, tx, store.SingleOperatorPolicy{TenantID: tenantA, Enabled: true, SetBy: "ana", SetAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if alone, err := st.SingleOperatorStanding(ctx, tenantA, "ana", authz.ApprovalKind("unlisted")); err != nil || alone {
		t.Fatalf("standing for a kind without an entry = %v, %v; want false", alone, err)
	}
}

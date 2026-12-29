// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// A person whose role comes from the identity provider's group is a second operator, also when a
// member record exists for them that names no role. A record that names a role decides their
// rights alone, and an offboarded person operates nothing.
func TestSecondOperatorFromGroupRuleCountsWithARoleLessMemberRecord(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	var sequence uint64
	apply := func(change func(tx pgx.Tx, sequence uint64) error) {
		t.Helper()
		sequence++
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return change(tx, sequence) }); err != nil {
			t.Fatal(err)
		}
	}
	member := func(roles []string) {
		apply(func(tx pgx.Tx, seq uint64) error {
			return st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: "bob@corp.test", Roles: roles, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: seq})
		})
	}
	for _, subject := range []string{"alice@corp.test", "bob@corp.test"} {
		apply(func(tx pgx.Tx, seq uint64) error {
			return st.ApplySSOSignInTx(ctx, tx, tenantA, "ref-"+subject, subject, subject, "", "oidc", []string{"admin"}, "group_rule", now, seq)
		})
	}
	only := func(want bool, when string) {
		t.Helper()
		got, err := st.OnlyOperator(ctx, tenantA, "alice@corp.test", authz.ApprovalCertificates)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s: alice is the only operator = %v, want %v", when, got, want)
		}
	}
	only(false, "both administrators by group rule")
	member([]string{})
	only(false, "a member record that names no role")
	member([]string{"viewer"})
	only(true, "a member record that names a role that does not operate")
	apply(func(tx pgx.Tx, seq uint64) error {
		return st.ApplyTenantMemberOffboardedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: "bob@corp.test", Roles: []string{}, Source: "manual", Status: "offboarded", CreatedAt: now, UpdatedAt: now, EventSequence: seq})
	})
	only(true, "an offboarded member")
}

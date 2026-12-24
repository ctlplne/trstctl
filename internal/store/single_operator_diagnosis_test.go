// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

func TestDiagnoseSingleOperatorNamesWhoCanOperate(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	member := func(subject string, roles ...string) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: subject, Roles: roles, Source: "manual", Status: "active",
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(), EventSequence: 1})
		}); err != nil {
			t.Fatal(err)
		}
	}
	member("jane@example.test", "admin")
	member("auditor@example.test", "auditor")

	d, err := st.DiagnoseSingleOperator(ctx, tenantA, "bootstrap-admin", authz.ApprovalCertificates)
	if err != nil {
		t.Fatal(err)
	}
	if d.Enabled || d.SubjectOperates || !slices.Equal(d.Operators, []string{"jane@example.test"}) {
		t.Fatalf("diagnosis for a token of another subject = %+v; want mode off, only jane operating, subject not among them", d)
	}
	if d, err = st.DiagnoseSingleOperator(ctx, tenantA, "jane@example.test", authz.ApprovalCertificates); err != nil || !d.SubjectOperates {
		t.Fatalf("diagnosis for the operator = %+v (%v); want the subject among the operators", d, err)
	}
}

// Who could decide a waiting request ends the standing of a single operator, and nobody else:
// a person who answers notices or asks for certificates does not, a person whose identity
// provider gives them an operating role does.
func TestOnlyPeopleWhoCanDecideEndSingleOperatorStanding(t *testing.T) {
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
	role := func(name string, permissions ...string) {
		t.Helper()
		apply(func(tx pgx.Tx, seq uint64) error {
			return st.ApplyTenantCustomRoleUpsertedTx(ctx, tx, store.TenantCustomRole{TenantID: tenantA, Name: name, Permissions: permissions, UpdatedAt: now, EventSequence: seq})
		})
	}
	member := func(subject, role string) {
		t.Helper()
		apply(func(tx pgx.Tx, seq uint64) error {
			return st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: subject, Roles: []string{role}, Source: "manual", Status: "active",
				CreatedAt: now, UpdatedAt: now, EventSequence: seq})
		})
	}
	only := func(want bool, why string) {
		t.Helper()
		if got, err := st.OnlyOperator(ctx, tenantA, "jane", authz.ApprovalCertificates); err != nil || got != want {
			t.Errorf("%s: jane is the only operator = %v (%v), want %v", why, got, err, want)
		}
	}
	member("jane", "admin")
	role("responder", "notifications:read", "notifications:write", "certs:read", "audit:archive.read", "certs:request")
	member("olivia", "responder")
	only(true, "a person who answers notices")
	member("dora", "former-role")
	only(false, "a role that this tenant does not define")
	role("former-role", "certs:read")
	only(true, "the same role once it is defined and only reads")
	role("responder", "notifications:write", "certs:issue")
	only(false, "the same person once their role issues")
	role("responder", "notifications:write")
	only(true, "the role without that permission again")

	signIn := func(subject, from string, roles ...string) {
		t.Helper()
		apply(func(tx pgx.Tx, seq uint64) error {
			return st.ApplySSOSignInTx(ctx, tx, tenantA, "ref-"+subject, subject, subject, "", "oidc", roles, from, now, seq)
		})
	}
	signIn("viewer@corp.test", "group_rule", "viewer")
	only(true, "a person whose identity provider lets them look")
	signIn("olivia", "member_record", "responder")
	only(true, "a member who signs in through an identity provider")
	signIn("ops@corp.test", "group_rule", "operator")
	only(false, "a person whose identity provider makes them an operator")
	d, err := st.DiagnoseSingleOperator(ctx, tenantA, "jane", authz.ApprovalCertificates)
	if err != nil || !slices.Equal(d.Operators, []string{"jane", "ops@corp.test"}) {
		t.Fatalf("operators = %v (%v), want jane and ops@corp.test", d.Operators, err)
	}
}

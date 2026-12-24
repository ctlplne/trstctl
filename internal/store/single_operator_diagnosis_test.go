// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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

	d, err := st.DiagnoseSingleOperator(ctx, tenantA, "bootstrap-admin")
	if err != nil {
		t.Fatal(err)
	}
	if d.Enabled || d.SubjectOperates || !slices.Equal(d.Operators, []string{"jane@example.test"}) {
		t.Fatalf("diagnosis for a token of another subject = %+v; want mode off, only jane operating, subject not among them", d)
	}
	if d, err = st.DiagnoseSingleOperator(ctx, tenantA, "jane@example.test"); err != nil || !d.SubjectOperates {
		t.Fatalf("diagnosis for the operator = %+v (%v); want the subject among the operators", d, err)
	}
}

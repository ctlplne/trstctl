// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// In a restricted secrets project only its writers can decide a change, so a
// second person who may change secrets elsewhere does not end the standing of
// the project's only writer. In an open project they do.
func TestOnlyWritersEndSingleOperatorStandingInARestrictedProject(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.SystemPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	for i, subject := range []string{"jane", "olivia"} {
		sequence := uint64(i + 1) // #nosec G115 -- one of two (CWE-190)
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: subject, Roles: []string{"admin"}, Source: "manual", Status: "active",
				CreatedAt: now, UpdatedAt: now, EventSequence: sequence})
		}); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO tenant_single_operator (tenant_id, enabled, set_by, set_at) VALUES ($1, true, 'jane', now())`, tenantA)
	exec(`INSERT INTO secret_projects (tenant_id, slug, created_at, event_sequence) VALUES ($1, 'pay', now(), 1)`, tenantA)
	exec(`INSERT INTO secret_project_environments (tenant_id, project, slug, restricted, created_at, event_sequence)
		VALUES ($1, 'pay', 'prod', true, now(), 1), ($1, 'pay', 'dev', false, now(), 1)`, tenantA)
	exec(`INSERT INTO secret_project_members (tenant_id, project, subject, role, granted_at, event_sequence)
		VALUES ($1, 'pay', 'jane', 'developer', now(), 1)`, tenantA)
	standing := func(resourceID string, want bool, why string) {
		t.Helper()
		var got bool
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			var err error
			got, err = st.RequestSingleOperatorStandingTx(ctx, tx, "jane", store.OperationApprovalRequest{
				TenantID: tenantA, ResourceKind: "secret", ResourceID: resourceID, Action: "rotate"})
			return err
		}); err != nil || got != want {
			t.Errorf("%s: standing = %v (%v), want %v", why, got, err, want)
		}
	}
	standing("secret:pay/prod/db", true, "restricted, the other person is no member")
	standing("secret:pay/dev/db", false, "open environment")
	standing("secret:elsewhere", false, "outside any project")
	exec(`INSERT INTO secret_project_members (tenant_id, project, subject, role, granted_at, event_sequence)
		VALUES ($1, 'pay', 'olivia', 'viewer', now(), 2)`, tenantA)
	standing("secret:pay/prod/db", true, "restricted, the other member only reads")
	exec(`UPDATE secret_project_members SET role = 'developer' WHERE tenant_id = $1 AND subject = 'olivia'`, tenantA)
	standing("secret:pay/prod/db", false, "restricted, the other member writes there")
}

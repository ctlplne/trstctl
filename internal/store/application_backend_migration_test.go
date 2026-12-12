// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A configured deployment target is not operator approval to monitor it.
// Exercise the exact 0616 to 0617 boundary with the same identity ID in
// two tenants. Compare every historical column, including the target binding.
func testMigration0617ApplicationBackendsStartUnreviewed(t *testing.T) {
	const owner = "06170000-0000-4000-8000-000000000001"
	const identity = "06170000-0000-4000-8000-000000000002"
	stable := fmt.Sprintf(`SELECT (to_jsonb(i) - 'application_backend_review' - 'application_backend_sequence')::text
  FROM identities i WHERE tenant_id IN ('%s','%s') ORDER BY tenant_id,id`, tenantA, tenantB)
	runPopulatedDefaultMigrationHarness(t, 617, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenant := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO owners(tenant_id,id,kind,name)
      VALUES($1,$2,'service','Checkout')`, tenant, owner); err != nil {
					t.Fatal(err)
				}
				attrs := "{}"
				if i == 0 {
					attrs = `{"deployment_target_id":"06170000-0000-4000-8000-000000000003","profile":"checkout"}`
				}
				if _, err := pool.Exec(ctx, `INSERT INTO identities(tenant_id,id,kind,name,owner_id,status,attributes)
      VALUES($1,$2,'x509_certificate','checkout.test',$3,$4,$5::jsonb)`, tenant, identity, owner, []string{"deployed", "requested"}[i], attrs); err != nil {
					t.Fatal(err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			if want != 2 {
				t.Fatalf("seeded %d identities, want two", want)
			}
			for _, tenant := range []string{tenantA, tenantB} {
				var unreviewed bool
				if err := pool.QueryRow(ctx, `SELECT application_backend_review IS NULL AND application_backend_sequence=0
       FROM identities WHERE tenant_id=$1 AND id=$2`, tenant, identity).Scan(&unreviewed); err != nil || !unreviewed {
					t.Fatalf("tenant %s inherited a review or a sequence: unreviewed=%t error=%v", tenant, unreviewed, err)
				}
				if got := countRowsAsTenant(t, ctx, pool, tenant, "identities"); got != 1 {
					t.Fatalf("tenant %s sees %d identities after 0617, want one", tenant, got)
				}
			}
			// A sequence without a membership and a membership without a sequence
			// must both fail the new constraint, as must an empty comparison.
			const insert = `INSERT INTO identities(tenant_id,id,kind,name,owner_id,application_backend_sequence,application_backend_review)
    VALUES ($1,$2,'x509_certificate','new.test',$3,$4,$5::jsonb)`
			const member = `{"backends":[{"target_id":"06170000-0000-4000-8000-000000000003","revision":"v1"}]}`
			for _, bad := range []struct {
				seq    int
				review any
			}{{1, nil}, {0, member}, {1, `{"backends":[]}`}} {
				_, err := pool.Exec(ctx, insert, tenantA, uuid(tenantA, 6170), owner, bad.seq, bad.review)
				var constraint *pgconn.PgError
				if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "application_backend_members_present" {
					t.Fatalf("invalid membership %+v did not fail the review constraint: %v", bad, err)
				}
			}
			if _, err := pool.Exec(ctx, insert, tenantA, uuid(tenantA, 6170), owner, 1, member); err != nil {
				t.Fatalf("0617 rejected a nonempty review with a sequence: %v", err)
			}
		})
}

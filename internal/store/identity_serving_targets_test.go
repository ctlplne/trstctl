// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestIdentityServingTargetsNamesOnlyDestinationsHoldingTheCertificate(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	const identity = "49200000-0000-4000-8000-0000000000c1"
	insert := func(tenant, target, status string, offset string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO connector_delivery_receipts (id,tenant_id,identity_id,destination,connector,target,fingerprint,status,created_at,updated_at)
				VALUES (gen_random_uuid(),$1,$2::uuid,'connector.deploy','nginx',$3,'fp',$4,now() - $5::interval, now() - $5::interval)`,
				tenant, identity, target, status, offset)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert(tenantA, "web-1-shop", "verified", "2 minutes")
	insert(tenantA, "web-1-blog", "delivered", "2 minutes")
	insert(tenantA, "web-1-docs", "verified", "2 minutes")
	insert(tenantA, "web-1-docs", "containment_stopped", "1 minute") // taken down since
	insert(tenantA, "web-1-failed", "deploy_failed", "1 minute")
	insert(tenantB, "other-tenant", "verified", "1 minute")
	got, err := s.IdentityServingTargets(ctx, tenantA, identity, 10)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"web-1-blog", "web-1-shop"}; !slices.Equal(got, want) {
		t.Fatalf("serving targets = %v, want %v", got, want)
	}
}

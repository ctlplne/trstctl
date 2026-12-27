// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A host verified the certificate and the step to Deployed was refused: the site
// stayed Issued for good. It is listed as stuck, and only then.
func TestStuckInstallationsAreIssuedSitesTheirHostVerified(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	now := time.Now().UTC()
	const target = "66666666-6666-4666-8666-666666666666"
	seed := func(name, identityStatus, receiptStatus string, age time.Duration, receiptTarget string) string {
		t.Helper()
		owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		identity.Status, identity.Attributes = identityStatus, json.RawMessage(`{"deployment_target_id":"`+target+`"}`)
		if err := s.UpsertIdentity(ctx, identity); err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO connector_delivery_receipts
				(id,tenant_id,identity_id,destination,connector,target,status,fingerprint,bound_target_id,idempotency_key,created_at,updated_at)
				VALUES(gen_random_uuid(),$1,$2,'connector.deploy','nginx','shop',$3,'fingerprint-'||$4,$5,$4,$6,$6)`,
				tenantA, identity.ID, receiptStatus, name, receiptTarget, now.Add(-age))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return identity.ID
	}
	stuck := seed("stuck.example.test", "issued", "verified", time.Hour, target)
	seed("just-now.example.test", "issued", "verified", time.Second, target)
	seed("deployed.example.test", "deployed", "verified", time.Hour, target)
	seed("unchecked.example.test", "issued", "delivered", time.Hour, target)
	seed("elsewhere.example.test", "issued", "verified", time.Hour, "77777777-7777-4777-8777-777777777777")

	sites, err := s.ListStuckInstallations(ctx, tenantA, now.Add(-time.Minute), 10)
	if err != nil || len(sites) != 1 || sites[0].IdentityID != stuck || !sites[0].Seen || sites[0].TargetID != target {
		t.Fatalf("stuck sites = %+v, %v; want the one that its host verified", sites, err)
	}
	if other, err := s.ListStuckInstallations(ctx, tenantB, now, 10); err != nil || len(other) != 0 {
		t.Fatalf("another organization sees %+v, %v", other, err)
	}
	tenants, err := s.TenantsWithStuckInstallations(ctx)
	if err != nil || len(tenants) != 1 || tenants[0] != tenantA {
		t.Fatalf("organizations with a stuck site = %v, %v", tenants, err)
	}
}

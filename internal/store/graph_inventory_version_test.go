// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
)

func TestGraphListingUsesCurrentTenantInventory(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	write := func(tenant, statement string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, statement, tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert := "INSERT INTO certificates(tenant_id, id, subject, fingerprint) SELECT $1,gen_random_uuid(), 'inventory graph', 'graph-' || n FROM generate_series(1,520) n"
	write(tenantA, insert)
	write(tenantB, insert)
	probe := func(tenant string, prior *store.GraphInventoryVersion) store.GraphListingInventory {
		t.Helper()
		v, err := s.ReadGraphListingInventory(ctx, tenant, false, prior)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// A new backend must commit its session marker before it can supply a version.
	first := probe(tenantA, nil)
	initial := probe(tenantA, first.Version)
	if initial.Version == nil {
		t.Fatal("large stock inventory did not produce a version")
	}
	if unchanged := probe(tenantA, initial.Version); !unchanged.Reused {
		t.Fatal("unchanged inventory rebuilt")
	}
	if other := probe(tenantB, initial.Version); other.Reused || len(other.Inventory.Certificates) != 520 {
		t.Fatal("another tenant reused the first tenant's inventory")
	}
	// Changing row visibility must invalidate an entry even when the owner
	// changes no inventory row and the table's physical file stays the same.
	_, err := s.SystemPool().Exec(ctx, "CREATE POLICY graph_listing_visibility ON certificates AS RESTRICTIVE FOR SELECT TO trstctl_app USING (fingerprint<>'graph-7')")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := s.SystemPool().Exec(context.Background(), "DROP POLICY IF EXISTS graph_listing_visibility ON certificates"); err != nil {
			t.Error(err)
		}
	})
	if restricted := probe(tenantA, initial.Version); restricted.Reused || len(restricted.Inventory.Certificates) != 519 {
		t.Fatal("accepted inventory from a broader row policy")
	}
	if _, err := s.SystemPool().Exec(ctx, "DROP POLICY graph_listing_visibility ON certificates"); err != nil {
		t.Fatal(err)
	}

	// One active transaction owns its current write connection. Its later
	// subtransaction can commit while the listing is on a different backend.
	var beforeCommit store.GraphListingInventory
	err = s.WithTenant(ctx, tenantA, func(writer pgx.Tx) error {
		if _, err := writer.Exec(ctx, "SELECT pg_current_xact_id()"); err != nil {
			return err
		}
		if _, err := writer.Exec(ctx, "SAVEPOINT staged"); err != nil {
			return err
		}
		if _, err := writer.Exec(ctx, "UPDATE certificates SET subject='committed writer' WHERE tenant_id=$1 AND fingerprint='graph-8'", tenantA); err != nil {
			return err
		}
		if otherBackend := probe(tenantA, initial.Version); otherBackend.Reused {
			t.Error("physical backend accepted another session's version")
		}
		beforeCommit = probe(tenantA, nil)
		if beforeCommit.Version == nil {
			t.Error("no version on the second backend")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if after := probe(tenantA, beforeCommit.Version); after.Reused {
		t.Fatal("accepted inventory before a competing writer committed")
	}
	t.Run("schema route to a restricted view", func(t *testing.T) {
		_, err := s.SystemPool().Exec(ctx, `CREATE SCHEMA graph_listing_route;
			CREATE VIEW graph_listing_route.certificates WITH (security_barrier=true) AS
			SELECT * FROM public.certificates WHERE tenant_id=NULLIF(current_setting('trstctl.tenant_id',true),'')::uuid
			AND fingerprint<>'graph-12';
			GRANT USAGE ON SCHEMA graph_listing_route TO trstctl_app;
			GRANT SELECT ON graph_listing_route.certificates TO trstctl_app`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := s.SystemPool().Exec(ctx, `DROP VIEW graph_listing_route.certificates; DROP SCHEMA graph_listing_route`); err != nil {
				t.Error(err)
			}
		}()
		original := tenancy.CurrentRouter()
		tenancy.SetRouter(graphListingViewRouter{})
		defer tenancy.SetRouter(original)
		routed, err := s.ReadGraphListingInventory(ctx, tenantA, false, initial.Version)
		if err != nil {
			t.Fatal(err)
		}
		if routed.Reused || routed.Version != nil || len(routed.Inventory.Certificates) != 519 {
			t.Fatal("schema route did not rebuild the currently visible view")
		}
		for _, c := range routed.Inventory.Certificates {
			if c.Fingerprint == "graph-12" {
				t.Fatal("schema route disclosed a hidden certificate")
			}
		}
	})
	write(tenantA, "UPDATE certificates SET subject='replacement subject' WHERE tenant_id=$1 AND fingerprint='graph-1'")
	updated := probe(tenantA, initial.Version)
	if updated.Reused {
		t.Fatal("accepted an update that preserved the row count")
	}
	seen := false
	for _, c := range updated.Inventory.Certificates {
		if c.Fingerprint == "graph-1" {
			seen = c.Subject == "replacement subject"
		}
	}
	if !seen {
		t.Fatal("replacement certificate missing")
	}
	write(tenantA, "DELETE FROM certificates WHERE tenant_id=$1 AND fingerprint='graph-1'")
	if deleted := probe(tenantA, updated.Version); deleted.Reused || len(deleted.Inventory.Certificates) != 519 {
		t.Fatal("accepted a deleted certificate")
	}
	write(tenantA, "UPDATE certificates SET issuance_idempotency_key='agentcsr:v2:inventory-fixture' WHERE tenant_id=$1 AND fingerprint='graph-2'")
	if keyed := probe(tenantA, nil); keyed.Version != nil || keyed.Reused || len(keyed.Inventory.Certificates) != 519 {
		t.Fatal("cached application-keyed host CSR evidence")
	}
}

// Only this test's first tenant moves to the alternate schema.
type graphListingViewRouter struct{ tenancy.PooledRouter }

func (graphListingViewRouter) TargetsFor(_ context.Context, tenantID string) (tenancy.Targets, error) {
	target := tenancy.Targets{Model: tenancy.IsolationPooled}
	if tenantID == tenantA {
		target.PostgresSchema = "graph_listing_route"
	}
	return target, nil
}

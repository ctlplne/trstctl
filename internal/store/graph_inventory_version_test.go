// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
)

func TestGraphListingRotatesVerifiedPostgresSessions(t *testing.T) {
	ctx := t.Context()
	fixture := newStore(t)
	seedTwoTenants(t, fixture)
	err := fixture.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates(tenant_id,id,subject,fingerprint)
			SELECT $1,gen_random_uuid(),'session-certificate-' || n,'session-fingerprint-' || n
			FROM generate_series(1,520) n`, tenantA)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	tracer := &setupTracer{}
	reader, err := store.Open(ctx, testDSN, store.WithPoolSizes(store.PoolSizes{Request: 2}), store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	pool := reader.SystemPool()
	held, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { held.Release() }()
	rotate := func() {
		t.Helper()
		next, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held.Release()
		held = next
	}
	var cache graph.ListingCache
	read := func() (body []byte, rebuilt bool) {
		t.Helper()
		tracer.take()
		listing, err := cache.Build(ctx, reader, tenantA, graph.BuildOptions{OmitAccess: true})
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := listing.WriteJSON(&output); err != nil {
			t.Fatal(err)
		}
		for _, sql := range tracer.take() {
			if strings.Contains(sql, "matching_jobs AS MATERIALIZED") {
				rebuilt = true
			}
		}
		return output.Bytes(), rebuilt
	}
	first, _ := read()
	if !bytes.Contains(first, []byte("session-fingerprint-42\"")) {
		t.Fatal("fixture certificate missing from the original graph")
	}
	// The first backend has committed its origin and published a full listing.
	read()
	body, rebuilt := read()
	if !bytes.Equal(body, first) || rebuilt {
		t.Fatal("first backend failed to reuse its own inventory")
	}
	rotate()
	body, rebuilt = read()
	if !bytes.Equal(body, first) || !rebuilt {
		t.Fatal("new backend must independently read the inventory")
	}
	body, rebuilt = read()
	if !bytes.Equal(body, first) || rebuilt {
		t.Fatalf("new backend read the same full inventory twice: rebuilt=%v", rebuilt)
	}
	for i := range 8 {
		rotate()
		body, rebuilt := read()
		if !bytes.Equal(body, first) || (i >= 4 && rebuilt) {
			t.Fatalf("read %d: same full listing=%v, rebuilt=%v", i, bytes.Equal(body, first), rebuilt)
		}
	}

	// Both backends have established their own cuts. Change visibility only
	// on one session, leaving the heap, row count and other connection intact.
	const policy = "graph_backend_session_visibility"
	_, err = fixture.SystemPool().Exec(ctx, `CREATE POLICY `+policy+` ON certificates AS RESTRICTIVE FOR SELECT TO trstctl_app
		USING (fingerprint <> 'session-fingerprint-42' OR current_setting('trstctl.graph_hide_one',true) IS DISTINCT FROM 'yes')`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := fixture.SystemPool().Exec(context.Background(), "DROP POLICY "+policy+" ON certificates")
		if err != nil {
			t.Errorf("remove graph fixture policy: %v", err)
		}
	})
	if _, err := held.Exec(ctx, "SELECT set_config('trstctl.graph_hide_one','yes',false)"); err != nil {
		t.Fatal(err)
	}
	rotate()
	restricted, rebuilt := read()
	if !rebuilt || bytes.Contains(restricted, []byte("session-fingerprint-42\"")) {
		t.Fatal("the restricted backend returned its earlier visibility")
	}
	rotate()
	ordinary, _ := read()
	if !bytes.Equal(ordinary, first) {
		t.Fatal("the ordinary backend lost its visible certificate")
	}
	t.Run("pooler discards the cursor between transactions", func(t *testing.T) {
		prior, err := reader.ReadGraphListingInventory(ctx, tenantA, false, nil)
		if err != nil || prior.Version == nil {
			t.Fatalf("obtain a version on the ordinary backend: %v", err)
		}
		original := tenancy.CurrentRouter()
		router := &graphDiscardRouter{reader: reader}
		tenancy.SetRouter(router)
		defer tenancy.SetRouter(original)
		fresh, err := reader.ReadGraphListingInventory(ctx, tenantA, false, prior.Version)
		if err != nil || fresh.Reused || fresh.Version != nil || len(fresh.Inventory.Certificates) != 520 || router.transactions != 2 {
			t.Fatalf("inventory after cursor loss: rows=%d reused=%v version=%v transactions=%d err=%v",
				len(fresh.Inventory.Certificates), fresh.Reused, fresh.Version != nil, router.transactions, err)
		}
	})
}

// One connection is held by the test. Reset the other before each tenant
// transaction, as a transaction pooler can when returning a connection.
type graphDiscardRouter struct {
	tenancy.PooledRouter
	reader       *store.Store
	transactions int
}

func (r *graphDiscardRouter) TargetsFor(ctx context.Context, tenantID string) (tenancy.Targets, error) {
	r.transactions++
	if r.transactions > 2 {
		return tenancy.Targets{}, errors.New("graph read kept retrying after cursor loss")
	}
	if _, err := r.reader.SystemPool().Exec(ctx, "CLOSE ALL"); err != nil {
		return tenancy.Targets{}, err
	}
	return r.PooledRouter.TargetsFor(ctx, tenantID)
}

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

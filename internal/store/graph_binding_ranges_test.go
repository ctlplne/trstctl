// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestGraphBindingRangesReadOneSnapshotAcrossHostReferences(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const owner = "21800000-0000-4000-8000-000000000011"
	const identity = "21800000-0000-4000-8000-000000000012"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "host reference ranges"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{TenantID: tenantA, ID: owner, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertIdentity(ctx, store.Identity{TenantID: tenantA, ID: identity, OwnerID: owner,
		Name: "range.example", Kind: store.KindX509Certificate, Status: "issued", Attributes: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	const prefix = "21800000-0000-4000-8001-"
	id := func(n int) string { return fmt.Sprintf("%s%012d", prefix, n) }
	var hostJob int64
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		payload := []byte(fmt.Sprintf(`{"identity_id":%q}`, identity))
		if err := tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role)
			VALUES($1,'endpoint.renew',$2,'range-host','host') RETURNING id`, tenantA, payload).Scan(&hostJob); err != nil {
			return err
		}
		ref := store.AgentCSRRefText(tenantA, hostJob)
		if ref == "" {
			return errors.New("missing host job reference")
		}
		_, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,issuance_idempotency_key)
			SELECT ($2 || lpad(n::text,12,'0'))::uuid,$1,'range.example','ref-' || n,
				'agentcsr:v2:' || $3 || ':' || n || ':0123456789abcdef'
			FROM generate_series(1,1001) n`, tenantA, prefix, ref)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	insertLegacy := func(n int) error {
		return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,issuance_idempotency_key)
				VALUES ($1,$2,'range.example',$3,$4)`, id(n), tenantA, fmt.Sprintf("legacy-%d", n), fmt.Sprintf("agentcsr:%d:%d:0123456789abcdef", hostJob, n))
			return err
		})
	}
	if err := insertLegacy(1002); err != nil {
		t.Fatal(err)
	}
	count := 0
	err = s.WalkInventoryCertificateBindings(ctx, tenantA, func(cert, bound string) error {
		count++
		if cert != id(count) || bound != identity {
			return fmt.Errorf("binding %d = (%s,%s), want (%s,%s)", count, cert, bound, id(count), identity)
		}
		if count == 1 {
			// A concurrent issuance commits before the second reference range.
			return insertLegacy(1003)
		}
		return nil
	})
	if err != nil || count != 1002 {
		t.Fatalf("snapshot returned %d ordered bindings, want 1002: %v", count, err)
	}
	interrupted := errors.New("consumer finished")
	seen := 0
	err = s.WalkInventoryCertificateBindings(ctx, tenantA, func(cert, bound string) error {
		seen++
		if cert == id(1003) && bound == identity {
			return interrupted
		}
		return nil
	})
	if !errors.Is(err, interrupted) || seen != 1003 {
		t.Fatalf("next read saw %d bindings and returned %v, want 1003 and consumer error", seen, err)
	}
}

// Sparse host references must be discoverable without reading every ordinary
// certificate again. Measure the production query under the tenant's RLS role.
func TestGraphHostReferenceLookupSkipsOrdinaryCertificates(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates (id,tenant_id,subject,fingerprint,issuance_idempotency_key)
			SELECT gen_random_uuid(),$1,'ordinary.example','ordinary-' || n,'issue:transition:ordinary-' || n
			FROM generate_series(1,8192) n`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE certificates"); err != nil {
		t.Fatal(err)
	}
	rec := &queryRecorder{from: "certificates"}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := reader.WalkInventoryCertificateBindings(ctx, tenantA, func(cert, identity string) error {
		return fmt.Errorf("unexpected binding for ordinary certificate %s to %s", cert, identity)
	}); err != nil {
		t.Fatal(err)
	}
	for _, q := range rec.calls {
		if !strings.Contains(q.sql, "issuance_idempotency_key LIKE") {
			continue
		}
		var raw []byte
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+q.sql, q.args...).Scan(&raw)
		}); err != nil {
			t.Fatal(err)
		}
		var result []struct {
			Plan struct {
				Rows  int `json:"Actual Rows"`
				Hits  int `json:"Shared Hit Blocks"`
				Reads int `json:"Shared Read Blocks"`
			}
		}
		if err := json.Unmarshal(raw, &result); err != nil || len(result) != 1 {
			t.Fatalf("read host reference plan: %v", err)
		}
		plan := result[0].Plan
		// One empty lookup needs only the index descent. Allow ample room
		// for different page layouts while rejecting a scan of the inventory.
		if blocks := plan.Hits + plan.Reads; plan.Rows != 0 || blocks > 32 {
			t.Fatalf("lookup of absent host references returned %d rows and touched %d blocks", plan.Rows, blocks)
		}
		t.Logf("lookup of absent host references touched %d blocks", plan.Hits+plan.Reads)
		return
	}
	t.Fatal("missing host reference query")
}

// Immediately after import, PostgreSQL can estimate a handful of identities in
// a tenant containing thousands. Measure the actual comparisons inside that
// import transaction, before autovacuum can collect statistics on the new rows.
func TestGraphBindingColdImportDoesNotRescanTenantPerCertificate(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	rec := &queryRecorder{from: "certificates"}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := reader.WalkInventoryCertificateBindings(ctx, tenantA, func(string, string) error { return errors.New("unexpected binding before import") }); err != nil {
		t.Fatal(err)
	}
	for _, q := range rec.calls {
		if !strings.Contains(q.sql, "WITH selected AS MATERIALIZED") {
			continue
		}
		var raw []byte
		err = s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			for _, sql := range []string{
				"INSERT INTO owners(tenant_id,id,kind,name) VALUES($1,'eaca0000-0000-4000-8000-000000000001','Service','bulk import')",
				"INSERT INTO identities(tenant_id,id,kind,name,owner_id) SELECT $1,md5('identity'||n)::uuid,'x509_certificate','identity-'||n,'eaca0000-0000-4000-8000-000000000001' FROM generate_series(1,2048)n",
				"INSERT INTO certificates(tenant_id,id,subject,fingerprint,issuance_idempotency_key) SELECT $1,md5('cert'||n)::uuid,'bulk','fingerprint-'||n,'issue:transition:bulk-'||n FROM generate_series(1,2048)n",
				"INSERT INTO identity_transitions(tenant_id,identity_id,seq,event_type,from_state,to_state,occurred_at,idempotency_key) SELECT $1,md5('identity'||n)::uuid,1,'identity.issued','requested','issued',now(),'bulk-'||n FROM generate_series(1,2048)n",
			} {
				if _, e := tx.Exec(ctx, sql, tenantA); e != nil {
					return e
				}
			}
			return tx.QueryRow(ctx, "EXPLAIN (ANALYZE,FORMAT JSON) "+q.sql, q.args...).Scan(&raw)
		})
		if err != nil {
			t.Fatal(err)
		}
		var result []struct{ Plan bindingPlanNode }
		if err := json.Unmarshal(raw, &result); err != nil || len(result) != 1 {
			t.Fatalf("invalid binding plan: %v", err)
		}
		const imported = 2048
		if got := result[0].Plan.Rows; got != imported {
			t.Fatalf("returned %d bindings for %d issued identities", got, imported)
		}
		// This allows 32 discarded candidates per certificate across the whole
		// plan. Comparing each binding to every identity rejects over 4 million.
		discarded := result[0].Plan.discarded()
		if discarded > 32*imported {
			t.Fatalf("discarded %d candidates for %d exact bindings", discarded, imported)
		}
		t.Logf("returned %d exact bindings, discarded %d candidates", imported, discarded)
		return
	}
	t.Fatal("missing full-inventory binding query")
}

type bindingPlanNode struct {
	Relation     string `json:"Relation Name"`
	Hits         int64  `json:"Shared Hit Blocks"`
	Reads        int64  `json:"Shared Read Blocks"`
	Rows         int64  `json:"Actual Rows"`
	Loops        int64  `json:"Actual Loops"`
	Filtered     int64  `json:"Rows Removed by Filter"`
	JoinFiltered int64  `json:"Rows Removed by Join Filter"`
	Plans        []bindingPlanNode
}

func (n bindingPlanNode) discarded() int64 {
	total := n.Loops * (n.Filtered + n.JoinFiltered)
	for _, child := range n.Plans {
		total += child.discarded()
	}
	return total
}

func TestGraphInventoryBindingReadsScaleWithTheCertificateSet(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	const identities = 4096
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO owners(tenant_id,id,kind,name)
			VALUES ($1,'21800100-0000-4000-8000-000000000001','Service','graph owner')`, tenantA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO identities(tenant_id,id,kind,name,owner_id)
			SELECT $1, ('21800101-0000-4000-8000-' || lpad(n::text,12,'0'))::uuid,
				'x509_certificate','identity-' || n,'21800100-0000-4000-8000-000000000001'
			FROM generate_series(1,$2::int) n`, tenantA, identities)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rec := &queryRecorder{from: "certificates"}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	first := 1
	for _, count := range []int{1, identities / 4, identities} {
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			for _, query := range []string{
				`INSERT INTO certificates(tenant_id,id,subject,fingerprint,issuance_idempotency_key)
				 SELECT $1, ('21800102-0000-4000-8000-' || lpad(n::text,12,'0'))::uuid,
				 'graph certificate','graph-fp-' || n,'issue:transition:graph-' || n FROM generate_series($2::int,$3::int) n`,
				`INSERT INTO identity_transitions(tenant_id,identity_id,seq,event_type,from_state,to_state,occurred_at,idempotency_key)
				 SELECT $1, ('21800101-0000-4000-8000-' || lpad(n::text,12,'0'))::uuid,1,
				 'identity.issued','requested','issued',now(),'graph-' || n FROM generate_series($2::int,$3::int) n`,
			} {
				if _, err := tx.Exec(ctx, query, tenantA, first, count); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		first = count + 1
		if _, err := s.SystemPool().Exec(ctx, "ANALYZE identities; ANALYZE certificates; ANALYZE identity_transitions"); err != nil {
			t.Fatal(err)
		}
		inventory, err := reader.ReadGraphCredentialInventory(ctx, tenantA, false, false)
		if err != nil || len(inventory.Bindings) != count {
			t.Fatalf("graph with %d certificates returned %d bindings: %v", count, len(inventory.Bindings), err)
		}
		for i, binding := range inventory.Bindings {
			suffix := fmt.Sprintf("-0000-4000-8000-%012d", i+1)
			if binding.CertificateID != "21800102"+suffix || binding.IdentityID != "21800101"+suffix {
				t.Fatalf("binding %d in graph with %d certificates: %+v", i, count, binding)
			}
		}
		q := rec.take(t)
		var raw []byte
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+q.sql, q.args...).Scan(&raw)
		}); err != nil {
			t.Fatal(err)
		}
		var plans []struct{ Plan bindingPlanNode }
		if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
			t.Fatalf("invalid binding plan: %v", err)
		}
		// A single certificate can use one index descent. A full inventory
		// should read the identity pages together. A page allowance per
		// certificate leaves room for different PostgreSQL heap layouts.
		pages := plans[0].Plan.identityPages()
		if pages > int64(max(16, count)) {
			t.Fatalf("identity lookup touched %d pages with certificate count %d and identity count %d", pages, count, identities)
		}
		t.Logf("identity lookup touched %d pages with certificate count %d and identity count %d", pages, count, identities)
	}
}

func (n bindingPlanNode) identityPages() int64 {
	if n.Relation == "identities" {
		return n.Hits + n.Reads
	}
	var total int64
	for _, child := range n.Plans {
		total += child.identityPages()
	}
	return total
}

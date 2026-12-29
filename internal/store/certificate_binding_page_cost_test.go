// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestCertificateBindingPageLooksUpMatchingReceiverKeys(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	const owner = "785a0000-0000-4000-8000-000000000010"
	const fromJob = "785a0000-0000-4000-8000-000000000011"
	const fromTransition = "785a0000-0000-4000-8000-000000000012"
	if err := s.UpsertOwner(ctx, store.Owner{TenantID: tenantA, ID: owner, Kind: store.OwnerService, Name: "binding history"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{fromJob, fromTransition} {
		if err := s.UpsertIdentity(ctx, store.Identity{TenantID: tenantA, ID: id, OwnerID: owner, Kind: store.KindX509Certificate, Name: id, Status: "deployed"}); err != nil {
			t.Fatal(err)
		}
	}
	var ids []string
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, idempotency_key, payload)
			SELECT $1, 'ca.issue', 'transition:flow-' || n, convert_to(jsonb_build_object('identity_id',$2::text)::text,'UTF8')
			FROM generate_series(1, 16384) n`, tenantA, fromJob); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO identity_transitions
				(tenant_id, identity_id, seq, event_type, from_state, to_state, occurred_at, idempotency_key)
			SELECT $1, $2, n, 'identity.issued', 'requested', 'issued', now(), 'flow-' || n
			FROM generate_series(1, 16384) n`, tenantA, fromTransition); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `INSERT INTO certificates (id, tenant_id, subject, fingerprint, issuance_idempotency_key)
			SELECT gen_random_uuid(), $1, 'page', 'fp-' || n, 'issue:transition:flow-' || n
			FROM generate_series(1, 100) n RETURNING id::text`, tenantA)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE outbox; ANALYZE identity_transitions; ANALYZE certificates; ANALYZE identities"); err != nil {
		t.Fatal(err)
	}
	rec := &queryRecorder{from: "certificates"}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	got, err := reader.CertificateIdentityBindings(ctx, tenantA, ids)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if !slices.Equal(got[id], []string{fromJob, fromTransition}) {
			t.Fatalf("certificate %s has bindings %v", id, got[id])
		}
	}
	q := rec.take(t)
	var plan []byte
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+q.sql, q.args...).Scan(&plan)
	}); err != nil {
		t.Fatal(err)
	}
	// Either an index or a bounded scan is valid. Scanning a tenant's entire
	// history for a page fails this check.
	visited := visitedRows(t, plan)
	for _, table := range []string{"outbox", "identity_transitions"} {
		if visited[table] < len(ids) || visited[table] > 10*len(ids) {
			t.Errorf("%s visited %d rows for %d matching receiver keys", table, visited[table], len(ids))
		}
	}
}

// visitedRows counts, per table, the rows that an EXPLAIN (ANALYZE, FORMAT JSON) plan read.
func visitedRows(t *testing.T, plan []byte) map[string]int {
	t.Helper()
	type node struct {
		Table    string  `json:"Relation Name"`
		Rows     float64 `json:"Actual Rows"`
		Loops    int     `json:"Actual Loops"`
		Filtered float64 `json:"Rows Removed by Filter"`
		Plans    []node
	}
	var parsed []struct{ Plan node }
	if err := json.Unmarshal(plan, &parsed); err != nil || len(parsed) != 1 {
		t.Fatalf("read the query plan: %v", err)
	}
	visited := map[string]int{}
	var count func(node)
	count = func(n node) {
		visited[n.Table] += int(float64(n.Loops) * (n.Rows + n.Filtered))
		for _, child := range n.Plans {
			count(child)
		}
	}
	count(parsed[0].Plan)
	return visited
}

// batchedQuestion keeps the statement of a batch that contains a text, with its arguments.
type batchedQuestion struct {
	setupTracer
	containing string
	sql        string
	args       []any
}

func (q *batchedQuestion) TraceBatchQuery(_ context.Context, _ *pgx.Conn, d pgx.TraceBatchQueryData) {
	if strings.Contains(d.SQL, q.containing) {
		q.sql, q.args = d.SQL, d.Args
	}
}

// Whether a person has to act on the certificates of a page is asked about those alone. It
// read every managed identity, delivery and certificate of the tenant for each page.
func TestNeedsActionReadsThePageNotTheEstate(t *testing.T) {
	const estate, page = 8192, 20
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	const owner = "785a0000-0000-4000-8000-000000000020"
	if err := s.UpsertOwner(ctx, store.Owner{TenantID: tenantA, ID: owner, Kind: store.OwnerService, Name: "estate"}); err != nil {
		t.Fatal(err)
	}
	var certs []store.Certificate
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for _, statement := range []string{
			`INSERT INTO identities (id, tenant_id, owner_id, kind, name, status)
			 SELECT md5('identity-' || n)::uuid, $1, $2, 'x509_certificate', 'site-' || n || '.test', 'deployed' FROM generate_series(1, $3::int) n`,
			`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, fingerprint, issuance_idempotency_key, source, status, not_before, not_after)
			 SELECT md5('issued-' || n)::uuid, $1, $2, 'CN=site-' || n || '.test', ARRAY['site-' || n || '.test'], 'issued-' || n, 'issue:' || n, 'issued', 'active', now() - interval '80 days', now() + interval '10 days' FROM generate_series(1, $3::int) n`,
			`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, fingerprint, source, status, not_before, not_after)
			 SELECT md5('found-' || n)::uuid, $1, $2, 'CN=found-' || n || '.test', ARRAY['found-' || n || '.test'], 'found-' || n, 'discovery', 'active', now() - interval '80 days', now() + interval '10 days' FROM generate_series(1, $3::int) n`,
			`INSERT INTO connector_delivery_receipts (id, tenant_id, identity_id, destination, connector, target, fingerprint, status, idempotency_key, created_at, updated_at)
			 SELECT md5('receipt-' || n)::uuid, $1, md5('identity-' || n)::uuid, 'connector.deploy', 'nginx', 'web-' || n || left($2::text, 0), 'issued-' || n, 'verified', 'receipt-' || n, now(), now() FROM generate_series(1, $3::int) n`,
		} {
			if _, err := tx.Exec(ctx, statement, tenantA, owner, estate); err != nil {
				return fmt.Errorf("%.90s: %w", statement, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE identities; ANALYZE certificates; ANALYZE connector_delivery_receipts; ANALYZE kubernetes_certificate_provenance"); err != nil {
		t.Fatal(err)
	}
	question := &batchedQuestion{containing: "late AS MATERIALIZED"}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(question))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if certs, err = reader.SearchOrderedCertificatesPage(ctx, tenantA, store.ZeroUUID, nil, page, nil, nil, "", "", nil, ""); err != nil || len(certs) != page {
		t.Fatalf("a page of %d: %v", len(certs), err)
	}
	facts, err := reader.CertificateFacts(ctx, tenantA, certs, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range certs {
		// trstctl renews what is in service; nobody renews what a scan found.
		if want := c.Source == "discovery"; facts.NeedsAction[c.ID] != want {
			t.Fatalf("%s needs a person = %t, want %t", c.Fingerprint, facts.NeedsAction[c.ID], want)
		}
	}
	var plan []byte
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+question.sql, question.args...).Scan(&plan)
	}); err != nil {
		t.Fatal(err)
	}
	visited := visitedRows(t, plan)
	for _, table := range []string{"identities", "certificates", "connector_delivery_receipts"} {
		if visited[table] > 10*page {
			t.Errorf("%s: %d rows read for a page of %d certificates", table, visited[table], page)
		}
	}
	t.Logf("rows read: %v", visited)
}

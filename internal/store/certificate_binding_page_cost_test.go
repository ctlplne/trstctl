// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"slices"
	"testing"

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
	// Count evidence rows actually visited. Either an index or a bounded scan
	// is valid. Scanning a tenant's entire history for a page fails this check.
	type node struct {
		Table    string `json:"Relation Name"`
		Rows     int    `json:"Actual Rows"`
		Loops    int    `json:"Actual Loops"`
		Filtered int    `json:"Rows Removed by Filter"`
		Plans    []node
	}
	var parsed []struct{ Plan node }
	if err := json.Unmarshal(plan, &parsed); err != nil || len(parsed) != 1 {
		t.Fatalf("read binding query plan: %v", err)
	}
	visited := map[string]int{}
	var count func(node)
	count = func(n node) {
		visited[n.Table] += n.Loops * (n.Rows + n.Filtered)
		for _, child := range n.Plans {
			count(child)
		}
	}
	count(parsed[0].Plan)
	for _, table := range []string{"outbox", "identity_transitions"} {
		if visited[table] < len(ids) || visited[table] > 10*len(ids) {
			t.Errorf("%s visited %d rows for %d matching receiver keys", table, visited[table], len(ids))
		}
	}
}

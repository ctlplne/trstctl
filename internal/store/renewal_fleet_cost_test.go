// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The scheduler, the renewal plan and an identity's own page read the whole fleet. They
// compared every certificate with every identity: a tenth of a second for 500 endpoints, fifteen seconds for 5,000,
// and over the statement timeout for 10,000, where nothing renewed any more. Rows visited
// say that without a clock: with the same fleet twice as large they may double, not
// quadruple.
func TestRenewalQueriesGrowWithTheFleetAndNotWithItsSquare(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	fixed := now.Add(30 * 24 * time.Hour)
	size := 0
	grow := func(to int) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO owners (id, tenant_id, kind, name)
				SELECT md5('fleet-owner')::uuid, $1, 'team', 'fleet' ON CONFLICT DO NOTHING`, tenantA); err != nil {
				return err
			}
			// One owner for all of them, as in a small team with many hosts. One endpoint in
			// fifty has no delivery history, so its certificate is found by its name.
			if _, err := tx.Exec(ctx, `INSERT INTO identities (id, tenant_id, kind, name, owner_id, status, attributes)
				SELECT md5('fleet-'||n)::uuid, $1, 'x509_certificate', 'host-'||n||'.example.test', md5('fleet-owner')::uuid, 'deployed',
				       jsonb_build_object('deployment_target_id', md5('target-'||n)::uuid)
				  FROM generate_series($2::int, $3::int) n`, tenantA, size+1, to); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO deployment_targets (id, tenant_id, name, type, revision_id, config)
				SELECT md5('target-'||n)::uuid, $1, 'host-'||n, 'nginx', 'r1', jsonb_build_object('verify_address', 'host-'||n||'.example.test:443')
				  FROM generate_series($2::int, $3::int) n`, tenantA, size+1, to); err != nil {
				return err
			}
			// Each was renewed three times. Ten are due, however large the fleet is.
			for generation, status := range []string{"superseded", "superseded", "superseded", "active"} {
				if _, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, issuer, serial, fingerprint, source, status, not_before, not_after)
					SELECT md5('cert-'||$4::int||'-'||n)::uuid, $1, md5('fleet-owner')::uuid, 'CN=host-'||n, ARRAY['host-'||n||'.example.test'], 'CA', $4::int||'-'||n,
					       md5('a'||$4::int||'-'||n)||md5('b'||$4::int||'-'||n), 'issued', $5,
					       $6::timestamptz - interval '10 days' - (3 - $4::int) * interval '60 days',
					       $6::timestamptz + interval '80 days' - (3 - $4::int) * interval '60 days' - CASE WHEN n % 100 = 0 AND n <= 1000 THEN interval '60 days' ELSE interval '0' END
					  FROM generate_series($2::int, $3::int) n`, tenantA, size+1, to, generation, status, now); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO connector_delivery_receipts (id, tenant_id, identity_id, destination, connector, target, bound_target_id, fingerprint, status, idempotency_key, created_at, updated_at)
					SELECT md5('receipt-'||$4::int||'-'||n)::uuid, $1, md5('fleet-'||n)::uuid, 'connector.deploy', 'nginx', 'host-'||n, md5('target-'||n)::uuid,
					       md5('a'||$4::int||'-'||n)||md5('b'||$4::int||'-'||n), 'verified', 'delivery-'||$4::int||'-'||n,
					       $5::timestamptz + $4::int * interval '1 minute', $5::timestamptz + $4::int * interval '1 minute'
					  FROM generate_series($2::int, $3::int) n WHERE n % 50 <> 1`, tenantA, size+1, to, generation, now); err != nil {
					return err
				}
			}
			// The jobs of those renewals stay in the outbox for a while.
			_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, delivered_at)
				SELECT $1, CASE g WHEN 1 THEN 'ca.renew' ELSE 'endpoint.renew' END,
				       convert_to(jsonb_build_object('identity_id', md5('fleet-'||n)::uuid)::text, 'UTF8'), 'job-'||g||'-'||n, 'delivered', now()
				  FROM generate_series($2::int, $3::int) n, generate_series(1, 2) g`, tenantA, size+1, to)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		size = to
		if _, err := s.SystemPool().Exec(ctx, "ANALYZE identities; ANALYZE certificates; ANALYZE connector_delivery_receipts; ANALYZE outbox"); err != nil {
			t.Fatal(err)
		}
	}
	rec := &queryRecorder{from: "identities"}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	visited := func(query func() (int, error), want int) int {
		t.Helper()
		if got, err := query(); err != nil || got != want {
			t.Fatalf("for %d endpoints the query returns %d rows, %v; want %d", size, got, err, want)
		}
		q := rec.take(t)
		var plan []byte
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) "+q.sql, q.args...).Scan(&plan)
		}); err != nil {
			t.Fatal(err)
		}
		type node struct {
			Rows     int `json:"Actual Rows"`
			Loops    int `json:"Actual Loops"`
			Filtered int `json:"Rows Removed by Filter"`
			Unjoined int `json:"Rows Removed by Join Filter"`
			Plans    []node
		}
		var parsed []struct{ Plan node }
		if err := json.Unmarshal(plan, &parsed); err != nil || len(parsed) != 1 {
			t.Fatalf("read the query plan: %v", err)
		}
		var count func(node) int
		count = func(n node) int {
			total := n.Loops * (n.Rows + n.Filtered + n.Unjoined)
			for _, child := range n.Plans {
				total += count(child)
			}
			return total
		}
		return count(parsed[0].Plan)
	}
	queries := []struct {
		name string
		run  func() (int, error)
		want func() int
	}{
		{"tenants with a due renewal", func() (int, error) {
			found, err := reader.TenantsWithRenewalIdentityCandidates(ctx, fixed, now)
			return len(found), err
		}, func() int { return 1 }},
		{"due renewals", func() (int, error) {
			found, err := reader.ListRenewalIdentityCandidates(ctx, tenantA, fixed, now)
			return len(found), err
		}, func() int { return 10 }},
		{"renewal plan", func() (int, error) {
			found, err := reader.ListLifecycleAutomationInventoryForReport(ctx, tenantA)
			return len(found), err
		}, func() int { return size }},
		{"certificates to warn about", func() (int, error) {
			found, err := reader.ListAlertableCertificates(ctx, tenantA, now, fixed)
			return len(found), err
		}, func() int { return 10 }},
		{"destinations without a verification", func() (int, error) {
			found, err := reader.DestinationsAwaitingVerification(ctx, tenantA, 25)
			return len(found), err
		}, func() int { return 25 }},
		{"what Home puts first", func() (int, error) {
			found, err := reader.HomeAttention(ctx, tenantA, now, 90*24*time.Hour, false)
			return found.EndedServed.Count + found.RenewalsFailed + found.RenewalsHeld + found.RevokedServed, err
		}, func() int { return 0 }},
		{"certificates of one identity", func() (int, error) {
			var identity string
			if err := s.SystemPool().QueryRow(ctx, `SELECT md5('fleet-77')::uuid::text`).Scan(&identity); err != nil {
				return 0, err
			}
			rec.from = "certificates"
			defer func() { rec.from = "identities" }()
			found, err := reader.IdentityRevocationCertificates(ctx, tenantA, identity, 0)
			return len(found), err
		}, func() int { return 4 }},
	}
	grow(1000)
	small := map[string]int{}
	for _, query := range queries {
		small[query.name] = visited(query.run, query.want())
	}
	grow(2000)
	for _, query := range queries {
		if got := visited(query.run, query.want()); got > 3*small[query.name] {
			t.Errorf("%s visits %d rows for 1,000 endpoints and %d for 2,000", query.name, small[query.name], got)
		}
	}
}

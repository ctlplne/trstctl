// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A certificate is found by the machine it was delivered to or seen on: the name of
// the deployment target, its connector, and the name, address or agent of the
// listener. A tenant never finds another tenant's machines, and a delivery that
// failed does not count as a place.
func TestSearchCertificatesFindsThemByMachine(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	seed := func(tenant, name string) string {
		t.Helper()
		fingerprint := strings.Repeat(name[:1], 64)
		if _, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenant, Subject: "CN=" + name, Issuer: "CN=local", Serial: "0" + name,
			Fingerprint: fingerprint, Source: "issued", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		return fingerprint
	}
	delivered, failed, seen, other := seed(tenantA, "delivered.example"), seed(tenantA, "failed.example"), seed(tenantA, "seen.example"), seed(tenantB, "other.example")
	exec := func(tenant, query string, args ...any) {
		t.Helper()
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, query, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	receipt := `INSERT INTO connector_delivery_receipts (id, tenant_id, destination, connector, target, fingerprint, status, created_at, updated_at)
		VALUES (gen_random_uuid(), $1, 'connector.deploy', $2, $3, $4, $5, now(), now())`
	exec(tenantA, receipt, tenantA, "nginx", "web-frankfurt-01", delivered, "verified")
	exec(tenantA, receipt, tenantA, "nginx", "web-failing-02", failed, "failed")
	exec(tenantB, receipt, tenantB, "nginx", "web-frankfurt-01", other, "verified")
	exec(tenantA, `INSERT INTO endpoint_verifications (tenant_id, endpoint_id, address, vantage, reached, observed_fingerprint, agent_common_name, last_checked_at)
		VALUES ($1, 'edge-7', '10.20.30.40:8443', 'relay', true, $2, 'agent-dmz-3', now())`, tenantA, seen)

	for query, want := range map[string][]string{
		"web-frankfurt":    {delivered},
		"WEB-FRANKFURT-01": {delivered},
		"nginx":            {delivered},
		"web-failing":      nil,
		"10.20.30.40":      {seen},
		"agent-dmz":        {seen},
		"edge-7":           {seen},
		"web-":             {delivered},
	} {
		rows, err := s.SearchCertificatesPage(ctx, tenantA, store.ZeroUUID, nil, 50, nil, nil, query)
		var got []string
		for _, c := range rows {
			got = append(got, c.Fingerprint)
		}
		if err != nil || len(got) != len(want) || (len(want) == 1 && got[0] != want[0]) {
			t.Errorf("search %q finds %v, %v; want %v", query, got, err, want)
		}
	}
	if rows, err := s.SearchCertificatesPage(ctx, tenantB, store.ZeroUUID, nil, 50, nil, nil, "agent-dmz"); err != nil || len(rows) != 0 {
		t.Errorf("another tenant finds %d certificates by this tenant's agent, %v", len(rows), err)
	}
}

// With 20,000 certificates, the search by machine answers within a few seconds' CPU
// and the plan reads the evidence tables once for the whole statement.
func TestSearchCertificatesByMachineOnALargeEstate(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	const estate = 20000
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, subject, sans, issuer, serial, fingerprint, source, status, not_before, not_after)
			SELECT md5('estate-cert-'||n)::uuid, $1, 'CN=host-'||n, ARRAY['host-'||n||'.estate.test'], 'CN=CA', 'serial-'||n,
			       md5('a'||n)||md5('b'||n), 'issued', 'active', now() - interval '1 day', now() + interval '30 days'
			  FROM generate_series(1, $2::int) n`, tenantA, estate); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO connector_delivery_receipts (id, tenant_id, destination, connector, target, fingerprint, status, created_at, updated_at)
			SELECT md5('estate-receipt-'||n)::uuid, $1, 'connector.deploy', 'nginx', 'target-'||(n % 500), md5('a'||n)||md5('b'||n), 'verified', now(), now()
			  FROM generate_series(1, $2::int) n`, tenantA, estate); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO endpoint_verifications (tenant_id, endpoint_id, address, vantage, reached, observed_fingerprint, agent_common_name, last_checked_at)
			SELECT $1, 'estate-edge-'||n, 'host-'||n||'.estate.test:443', 'relay', true, md5('a'||n)||md5('b'||n), 'agent-'||(n % 100), now()
			  FROM generate_series(1, 5000) n`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"certificates", "connector_delivery_receipts", "endpoint_verifications"} {
		if _, err := s.SystemPool().Exec(ctx, "ANALYZE "+table); err != nil {
			t.Fatal(err)
		}
	}
	started := time.Now()
	rows, err := s.SearchCertificatesPage(ctx, tenantA, store.ZeroUUID, nil, 50, nil, nil, "target-499")
	took := time.Since(started)
	if err != nil || len(rows) != 40 {
		t.Fatalf("search by target finds %d certificates, %v; want the 40 delivered to it", len(rows), err)
	}
	if took > 5*time.Second {
		t.Errorf("search by machine over %d certificates took %v", estate, took)
	}
	var plan string
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		explained, err := tx.Query(ctx, `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) SELECT id FROM certificates WHERE tenant_id = $1 AND id > $2`+
			store.CertificateSearchClauseForTest(4)+` ORDER BY id LIMIT $3`, tenantA, store.ZeroUUID, 50, "target-499")
		if err != nil {
			return err
		}
		defer explained.Close()
		var b strings.Builder
		for explained.Next() {
			var line string
			if err := explained.Scan(&line); err != nil {
				return err
			}
			b.WriteString(line + "\n")
		}
		plan = b.String()
		return explained.Err()
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("plan of the search by machine over %d certificates:\n%s", estate, plan)
	for _, table := range []string{"connector_delivery_receipts", "endpoint_verifications"} {
		if n := strings.Count(plan, "on "+table); n != 1 {
			t.Errorf("the plan reads %s %d times, want once for the statement:\n%s", table, n, plan)
		}
	}
}

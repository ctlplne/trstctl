// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Retiring the certificates that no scan finds, and reading the health counts, stay fast for an
// estate of 50,000 certificates that scans found, when a run completes and the last scan lists
// only a small part of them.
func TestNotFoundCertificatesAreRetiredWithinTheBudgetForAWholeEstate(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	const total, gone = 50000, 2000
	const sourceID, agentID = "0a0a0a0a-0000-4000-8000-000000000001", "0a0a0a0a-0000-4000-8000-0000000000a1"
	scan := func(id string, ago time.Duration) string {
		return "INSERT INTO discovery_runs (id, tenant_id, source_id, status, executed_by_agent_id, created_at, completed_at, target_results) VALUES ('" +
			id + "', '" + tenantA + "', '" + sourceID + "', 'succeeded', '" + agentID + "', now() - interval '" + ago.String() +
			"', now() - interval '" + ago.String() + "', '[{\"kind\":\"filesystem\",\"target\":\"scope\",\"status\":\"succeeded\"}]')"
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO agents (id, tenant_id, name, status) VALUES ($1, $2, 'web-1', 'active')`, agentID, tenantA); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_sources (id, tenant_id, kind, name, created_at, updated_at) VALUES ($1, $2, 'agent', 'agent:web-1:filesystem', now(), now())`, sourceID, tenantA); err != nil {
			return err
		}
		for _, q := range []string{scan("0a0a0a0a-0000-4000-8000-0000000000b1", 2*time.Hour), scan("0a0a0a0a-0000-4000-8000-0000000000b2", time.Hour)} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO certificates (tenant_id, id, subject, sans, fingerprint, source, status, not_before, not_after)
			SELECT $1, md5('nf-'||n)::uuid, 'CN=n'||n, ARRAY['n'||n||'.example.test'], md5('x'||n)||md5('y'||n), 'discovery:agent:filesystem', 'active', $2::timestamptz, $2::timestamptz + interval '10 days'
			  FROM generate_series(1, $3::int) n`, tenantA, now.Add(-time.Hour), total); err != nil {
			return err
		}
		// The newest scan lists all but the first `gone`; those were last listed by the older scan.
		_, err := tx.Exec(ctx, `INSERT INTO discovery_findings (id, tenant_id, run_id, source_id, kind, ref, provenance, fingerprint, metadata, discovered_at)
			SELECT md5('f-'||n)::uuid, $1, CASE WHEN n <= $3::int THEN '0a0a0a0a-0000-4000-8000-0000000000b1'::uuid ELSE '0a0a0a0a-0000-4000-8000-0000000000b2'::uuid END,
			       $2::uuid, 'x509_certificate', '/etc/ssl/n'||n||'.pem', 'filesystem', md5('x'||n)||md5('y'||n), '{}', now()
			  FROM generate_series(1, $4::int) n`, tenantA, sourceID, gone, total)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SystemPool().Exec(ctx, "ANALYZE certificates, discovery_findings, discovery_runs"); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	var retired int
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		presence, err := st.CertificatePresenceAfterRunTx(ctx, tx, tenantA, "0a0a0a0a-0000-4000-8000-0000000000b2")
		if err != nil {
			return err
		}
		if len(presence.InUse) != 0 {
			t.Errorf("%d certificates are in use again, want none", len(presence.InUse))
		}
		retired = len(presence.NotFound)
		return st.ApplyCertificatePresenceTx(ctx, tx, tenantA, presence.NotFound, presence.Replaced, presence.InUse, presence.ReplacedByScan, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	took := time.Since(begin)
	t.Logf("retired %d of %d in %v", retired, total, took.Round(time.Millisecond))
	if retired != gone || took > 30*time.Second {
		t.Fatalf("retired %d in %v, want %d within 30s", retired, took, gone)
	}
	begin = time.Now()
	health, err := st.CertificateHealth(ctx, tenantA, now, 25)
	if err != nil || health.Summary.NotFound != gone || health.Summary.Active != total-gone {
		t.Fatalf("health %+v (%v), want %d not found and %d active", health.Summary, err, gone, total-gone)
	}
	t.Logf("health view in %v", time.Since(begin).Round(time.Millisecond))
}

// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

type statementCounter struct{ n atomic.Int64 }

func (c *statementCounter) count(sql string) {
	if strings.Contains(sql, "tenant_id = $1") {
		c.n.Add(1)
	}
}

func (c *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	c.count(data.SQL)
	return ctx
}
func (c *statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (c *statementCounter) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (c *statementCounter) TraceBatchQuery(_ context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	c.count(data.SQL)
}
func (c *statementCounter) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

// The preview of a compromised CA reads the estate: 3,000 certificates on 3,000 sites of
// 500 hosts must cost a handful of statements, not one for each, and must end in seconds.
func TestCompromiseEstateReadsAreSetsNotOnePerSite(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const sites, hosts = 3000, 500
	caID := "0c0c0c0c-0000-4000-8000-000000000001"
	anchor := strings.Repeat("ab", 32)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for _, q := range []string{
			`INSERT INTO owners (id, tenant_id, kind, name) VALUES (md5('o')::uuid, $1, 'team', 'web')`,
			`INSERT INTO agents (id, tenant_id, name, status) SELECT md5('agent-'||n)::uuid, $1, 'host-'||n, 'active' FROM generate_series(1, 500) n`,
			`INSERT INTO deployment_targets (id, tenant_id, name, type, revision_id, config)
			   SELECT md5('t-'||n)::uuid, $1, 'site-'||n, 'nginx', 'r1', jsonb_build_object('executor', 'agent', 'required_agent_id', md5('agent-'||(n % 500 + 1))::uuid)
			     FROM generate_series(1, 3000) n`,
			`INSERT INTO identities (id, tenant_id, kind, name, owner_id, status, attributes)
			   SELECT md5('i-'||n)::uuid, $1, 'x509_certificate', 'site-'||n||'.example.test', md5('o')::uuid, 'deployed',
			          jsonb_build_object('deployment_target_id', md5('t-'||n)::uuid) FROM generate_series(1, 3000) n`,
			`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, issuer, serial, fingerprint, source, status, not_before, not_after, certificate_der)
			   SELECT md5('c-'||n)::uuid, $1, md5('o')::uuid, 'CN=site-'||n, ARRAY['site-'||n||'.example.test'], 'CA', 's-'||n,
			          md5('a-'||n)||md5('b-'||n), 'issued', 'active', now() - interval '1 day', now() + interval '80 days', '\x01'::bytea
			     FROM generate_series(1, 3000) n`,
			// One site in ten has no receipt, so its certificate is found by its name.
			`INSERT INTO connector_delivery_receipts (id, tenant_id, identity_id, destination, connector, target, bound_target_id, fingerprint, status, idempotency_key, created_at, updated_at)
			   SELECT md5('r-'||n)::uuid, $1, md5('i-'||n)::uuid, 'connector.deploy', 'nginx', 'site-'||n, md5('t-'||n)::uuid, md5('a-'||n)||md5('b-'||n), 'verified', 'd-'||n, now(), now()
			     FROM generate_series(1, 3000) n WHERE n % 10 <> 0`,
		} {
			if _, err := tx.Exec(ctx, q, tenantA); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ca_issued_certs (tenant_id, ca_id, serial, issued_at)
			SELECT $1, $2, 's-'||n, now() FROM generate_series(1, 3000) n`, tenantA, caID); err != nil {
			return err
		}
		sourceID, runID := "0c0c0c0c-0000-4000-8000-000000000002", "0c0c0c0c-0000-4000-8000-000000000003"
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_sources (id, tenant_id, kind, name, created_at, updated_at) VALUES ($1, $2, 'agent', 'trust', now(), now())`, sourceID, tenantA); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_runs (id, tenant_id, source_id, status, created_at) VALUES ($1, $2, $3, 'succeeded', now())`, runID, tenantA, sourceID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO discovery_findings (id, tenant_id, run_id, source_id, kind, ref, provenance, fingerprint, metadata, discovered_at)
			SELECT md5('f-'||n)::uuid, $1, $2, $3, 'trust-store', 'os//etc/ssl/ca.pem#'||n, 'agent', $4,
			       jsonb_build_object('agent_id', md5('agent-'||n)::uuid, 'trust_store_kind', 'os'), now() FROM generate_series(1, 500) n`,
			tenantA, runID, sourceID, anchor)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE identities; ANALYZE certificates; ANALYZE connector_delivery_receipts; ANALYZE ca_issued_certs; ANALYZE deployment_targets; ANALYZE agents; ANALYZE discovery_findings"); err != nil {
		t.Fatal(err)
	}
	counter := &statementCounter{}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(counter))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	start := time.Now()
	var fingerprints []string
	for after := ""; ; {
		page, err := reader.SignedLiveCertificatesPage(ctx, tenantA, []string{caID}, after, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range page {
			fingerprints, after = append(fingerprints, c.Fingerprint), c.ID
		}
		if len(page) < 1000 {
			break
		}
	}
	served, err := reader.SitesServing(ctx, tenantA, fingerprints)
	if err != nil {
		t.Fatal(err)
	}
	trusting, err := reader.TrustStoresHolding(ctx, tenantA, []string{anchor})
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	if len(fingerprints) != sites || len(served) != sites || len(trusting) != hosts {
		t.Fatalf("%d certificates, %d sites, %d trusting hosts; want %d, %d, %d", len(fingerprints), len(served), len(trusting), sites, sites, hosts)
	}
	for _, v := range served {
		if v.AgentName == "" || v.OwnerName != "web" || !v.TargetFound {
			t.Fatalf("site %+v", v)
		}
	}
	// Four pages of certificates, one read of the sites and one of the hosts.
	if n := counter.n.Load(); n > 8 {
		t.Fatalf("the estate took %d statements", n)
	}
	if took > 20*time.Second {
		t.Fatalf("the estate took %s", took)
	}
	t.Logf("%d statements in %s", counter.n.Load(), took)
}

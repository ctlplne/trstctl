// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"slices"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// seedScaleEstate stores certificates and discovery findings that name no owner. The findings are
// other records than the certificates: their fingerprints differ.
func seedScaleEstate(t *testing.T, st *store.Store, tenant string, certificates, findings int) {
	t.Helper()
	ctx := t.Context()
	source, run := guuid.NewString(), guuid.NewString()
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO certificates
			(id, tenant_id, subject, sans, issuer, serial, fingerprint, key_algorithm, not_before, not_after, source, created_at)
			SELECT gen_random_uuid(), $1::uuid, 'CN=host' || n || '.scale.test', ARRAY['host' || n || '.scale.test'], 'CN=Scale CA',
			       n::text, md5(n::text) || md5(n::text), 'ECDSA', now() - interval '10 days', now() + interval '300 days', 'discovery:network', now()
			  FROM generate_series(1, $2::int) AS n`, tenant, certificates); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_sources (id, tenant_id, kind, name, created_at, updated_at) VALUES ($1, $2, 'network', 'scale', now(), now())`, source, tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_runs (id, tenant_id, source_id, status, created_at) VALUES ($1, $2, $3, 'completed', now())`, run, tenant, source); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO discovery_findings
			(id, tenant_id, run_id, source_id, kind, ref, provenance, fingerprint, metadata, discovered_at)
			SELECT gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, 'x509_certificate', 'host' || n || '.scale.test:443', 'network',
			       md5('f' || n::text) || md5('g' || n::text), '{}', now()
			  FROM generate_series(1, $4::int) AS n`, tenant, run, source, findings)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A company with 40,000 certificates and 40,000 findings sees every one of them in the
// totals, and the answer says that it is complete. The time is logged and not asserted: a limit
// would fail on a busy host and prove nothing.
func TestOwnershipCountsCoverFortyThousandCertificatesAndFindings(t *testing.T) {
	a, st, tenant, _ := newCountsAPI(t)
	seedScaleEstate(t, st, tenant, 40000, 40000)
	start := time.Now()
	out, err := a.ownershipAttribution(t.Context(), tenant)
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("ownership attribution for %d records took %s", out.Summary["total"], took)
	if out.Summary["total"] != 80000 || out.Summary["orphaned"] != 80000 || out.WithoutOwnerByKind["certificate"] != 80000 {
		t.Fatalf("summary %v, without owner %v; want 80000 records, all without an owner", out.Summary, out.WithoutOwnerByKind)
	}
	if !out.Complete || len(out.TruncatedSources) != 0 || out.Notice != "" || out.ItemsTotal != 80000 {
		t.Fatalf("complete %v, cut %v, notice %q, total %d; want a complete answer", out.Complete, out.TruncatedSources, out.Notice, out.ItemsTotal)
	}
}

// A source with more records than the inventory reads is named, and the answer is not complete.
// A source with exactly as many records as the limit is complete.
func TestInventoryNamesTheSourcesItCut(t *testing.T) {
	a, st, tenant, _ := newCountsAPI(t)
	seedScaleEstate(t, st, tenant, 120, 100)
	defer func(was int) { maxNHIInventoryRowsPerSource = was }(maxNHIInventoryRowsPerSource)
	maxNHIInventoryRowsPerSource = 100
	out, err := a.ownershipAttribution(t.Context(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	if out.Complete || !slices.Equal(out.TruncatedSources, []string{"certificates"}) || out.Notice == "" {
		t.Fatalf("complete %v, cut %v, notice %q; want only the certificates cut", out.Complete, out.TruncatedSources, out.Notice)
	}
	if out.Summary["total"] != 200 || out.ItemsTotal != 200 {
		t.Fatalf("counted %d records, want the 100 certificates and 100 findings that were read", out.Summary["total"])
	}
	code, body := countsRequest(t, a, tenant, "/api/v1/owners/unowned")
	if code != 200 || body["records_complete"] != false || body["records_notice"] == "" || body["records_total"] != float64(200) {
		t.Fatalf("status %d, unowned answer %v; want records_complete false with a notice", code, body)
	}
}

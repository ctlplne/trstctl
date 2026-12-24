// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The first page of the unowned queue weighs an inventory of 20,000 certificates, none of them
// with an owner. The inventory reads at most maxNHIInventoryRowsPerSource rows of each kind, so
// that is how many it counts. The time is logged and not asserted: it is 0.25 s on an idle
// machine and twice that under load, and a limit would fail on a busy host and prove nothing.
func TestUnownedQueueFirstPageWithTwentyThousandCertificates(t *testing.T) {
	a, st, tenant, _ := newCountsAPI(t)
	ctx := t.Context()
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates
			(id, tenant_id, subject, sans, issuer, serial, fingerprint, key_algorithm, not_before, not_after, source, created_at)
			SELECT gen_random_uuid(), $1::uuid, 'CN=host' || n || '.scale.test', ARRAY['host' || n || '.scale.test'], 'CN=Scale CA',
			       n::text, md5(n::text) || md5(n::text), 'ECDSA', now() - interval '10 days', now() + interval '300 days', 'discovery:network', now()
			  FROM generate_series(1, 20000) AS n`, tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, err := a.ownershipAttribution(ctx, tenant)
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("ownership attribution for %d records took %s", out.Summary["total"], took)
	if out.Summary["total"] < maxNHIInventoryRowsPerSource {
		t.Fatalf("attribution counted %d records, want %d", out.Summary["total"], maxNHIInventoryRowsPerSource)
	}
}

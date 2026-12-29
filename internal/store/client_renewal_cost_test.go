// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A tenant with 5,000 devices that each hold ten certificates reads the health view every
// 30 seconds and runs the warning sweep. Deciding which certificates their clients did not
// renew must not grow with the square of the history. Half of the devices leave the subject
// empty, as ACME clients do, so the lookup has to use the names; and a cluster's reports of
// two years must not slow the views down. The limits are generous because the machine that
// runs the tests is busy; a lookup without the index takes minutes.
func TestLateClientCertificatesAreFoundWithinTheBudgetForAWholeEstate(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	const names, history, stopped = 5000, 10, 10 // one device in ten stopped
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates (tenant_id, id, subject, sans, fingerprint, source, issuance_idempotency_key, status, not_before, not_after)
			SELECT $1, md5('cost-'||n||'-'||k)::uuid, CASE WHEN n % 2 = 0 THEN 'CN=device-'||n ELSE '' END, ARRAY['device-'||n||'.example.test'],
			       md5('a'||n||'-'||k)||md5('b'||n||'-'||k), 'protocol:est', 'protocol-issue:est:'||n||'-'||k, 'active', s.start, s.start + interval '72 hours'
			  FROM generate_series(1, $2::int) n, generate_series(0, $3::int - 1) k,
			       LATERAL (SELECT $4::timestamptz - CASE WHEN n % $5::int = 0 THEN interval '60 hours' + (n % 12) * interval '1 hour'
			                                              ELSE interval '12 hours' + (n % 24) * interval '1 hour' END
			                       - k * interval '48 hours' AS start) s`,
			tenantA, names, history, now, stopped)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO kubernetes_certificate_provenance
			       (tenant_id, cluster_id, namespace, request_name, request_uid, certificate_name, certificate_uid, fingerprint, controller_id, report_id, observed_at, event_sequence)
			SELECT $1, $2, 'default', 'request-'||n, 'request-'||n, 'app-'||n % 500, 'app-'||n % 500, md5('c'||n)||md5('d'||n),
			       '0c0c0c0c-0000-4000-8000-00000000c001', '0c0c0c0c-0000-4000-8000-00000000c002', $3::timestamptz - n * interval '5 minutes', 1
			  FROM generate_series(1, 200000) n`, tenantA, renewalCluster, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SystemPool().Exec(ctx, "ANALYZE certificates, kubernetes_certificate_provenance"); err != nil {
		t.Fatal(err)
	}
	wantLate := names / stopped
	timed := func(name string, limit time.Duration, run func() (int, error), want int) {
		t.Helper()
		// The first run reads the table from disk and plans the statement; the view is read
		// again every 30 seconds, so the best of five is what it costs.
		var got int
		var err error
		took := time.Hour
		for range 5 {
			begin := time.Now()
			got, err = run()
			took = min(took, time.Since(begin))
		}
		t.Logf("%s: %d in %v", name, got, took.Round(time.Millisecond))
		if err != nil || got != want {
			t.Fatalf("%s: got %d, %v; want %d", name, got, err, want)
		}
		if took > limit {
			t.Errorf("%s took %v for %d certificates; the limit is %v", name, took, names*history, limit)
		}
	}
	measure := func(state string, limit time.Duration) {
		t.Helper()
		timed(state+": health view", limit, func() (int, error) {
			estate, err := st.CertificateEstate(ctx, tenantA, now)
			return estate.Renewal.NeedsAction, err
		}, wantLate)
		timed(state+": needs action count", limit, func() (int, error) {
			return st.CountMatchingCertificates(ctx, tenantA, nil, nil, "", &now, "")
		}, wantLate)
		timed(state+": warning sweep", limit, func() (int, error) {
			certs, err := st.ListAlertableCertificates(ctx, tenantA, now, now.Add(14*24*time.Hour))
			return len(certs), err
		}, wantLate)
	}
	// The estate as an earlier version left it, with every replaced certificate still active.
	// Nobody waits for these numbers: the migration runs before the server answers.
	measure("before 0649", time.Minute)
	// And as the migration leaves it, which is what recording gives.
	migration, err := os.ReadFile("migrations/0649_certificates_client_renewal_superseded.sql")
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	if _, err := st.SystemPool().Exec(ctx, string(migration)); err != nil {
		t.Fatal(err)
	}
	t.Logf("migration 0649 over %d certificates: %v", names*history, time.Since(begin).Round(time.Millisecond))
	var active int
	if err := st.SystemPool().QueryRow(ctx, `SELECT count(*) FROM certificates WHERE status = 'active'`).Scan(&active); err != nil || active != names {
		t.Fatalf("%d certificates are active after the migration, %v; want one per name (%d)", active, err, names)
	}
	measure("after 0649", 2*time.Second)

	// Recording one more certificate of a client looks for what it replaces. It is compared with
	// recording one that nobody renews, which looks for nothing. A renewal here replaces the
	// certificate that the estate holds active for a name.
	record := func(kind string, n int) time.Duration {
		best := time.Hour // of 20: what it costs when the machine does nothing else
		for i := range 20 {
			begin := time.Now()
			start, end := now.Add(-time.Hour), now.Add(71*time.Hour)
			name, key, subject := fmt.Sprintf("fresh-%s-%d", kind, i), "import:"+fmt.Sprint(n, i), ""
			switch kind {
			case "client":
				key = "protocol-issue:est:new-" + fmt.Sprint(n, i)
			case "renewal":
				key, name = "protocol-issue:est:new-"+fmt.Sprint(n, i), fmt.Sprintf("device-%d", 1+i*14)
			case "discovered":
				key = ""
			}
			if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				return st.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
					ID: fmt.Sprintf("0d0d0d0d-0000-4000-8000-%06d%06d", n, i), TenantID: tenantA, Subject: subject,
					SANs: []string{name + ".example.test"}, Fingerprint: fmt.Sprintf("%032x%032x", n, i), Serial: kind,
					Source: "protocol:est", IssuanceIdempotencyKey: key, NotBefore: &start, NotAfter: &end, CreatedAt: now,
				})
			}); err != nil {
				t.Fatal(err)
			}
			best = min(best, time.Since(begin))
		}
		return best
	}
	record("manual", 1) // the first recordings also open connections and plan
	manual, client, renewal, discovered := record("manual", 2), record("client", 3), record("renewal", 4), record("discovered", 5)
	t.Logf("recording a certificate: %v when nobody renews it, %v for a client's, %v for a client's that replaces one, %v for one that a scan found",
		manual.Round(10*time.Microsecond), client.Round(10*time.Microsecond), renewal.Round(10*time.Microsecond), discovered.Round(10*time.Microsecond))
	for kind, took := range map[string]time.Duration{"a client's certificate": client, "a client's renewal": renewal, "a certificate that a scan found": discovered} {
		if took-manual > 5*time.Millisecond {
			t.Errorf("recording %s costs %v more than any other with %d in the inventory; the limit is 5ms", kind, took-manual, names*history)
		}
	}
	timed("tenants with warnings", 2*time.Second, func() (int, error) {
		tenants, err := st.TenantsWithAlertableCertificates(ctx, now, now.Add(14*24*time.Hour))
		return len(tenants), err
	}, 1)
}

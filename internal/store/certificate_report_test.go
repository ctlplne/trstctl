// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The auditor's list holds what is in use, one row for each certificate: not one that no scan
// finds, not a root that a host trusts, and a revoked one only while a recent check sees it served.
func TestCertificateReportListsOnlyWhatIsInUse(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	for i, tc := range []struct{ name, status string }{
		{"live.example.test", "active"}, {"gone.example.test", "not_found"}, {"root.example.test", "trust_anchor"},
		{"revoked-served.example.test", "revoked"}, {"revoked-closed.example.test", "revoked"},
	} {
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO certificates (tenant_id, id, subject, sans, fingerprint, source, status, not_before, not_after)
				VALUES ($1, $2, $3, ARRAY[$3], $4, 'import', $5, $6, $7)`,
				tenantA, fmt.Sprintf("0b0b0b0b-0000-4000-8000-%012d", i), tc.name, fmt.Sprintf("report-%d", i), tc.status,
				now.Add(-time.Hour), now.Add(10*24*time.Hour))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(endpoint, address, fingerprint string, at time.Time) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyEndpointVerificationTx(ctx, tx, store.EndpointVerification{TenantID: tenantA, EndpointID: endpoint, Address: address,
				Vantage: "local", Reached: true, ObservedFingerprint: fingerprint, LastCheckedAt: at, EventSequence: 1})
		}); err != nil {
			t.Fatal(err)
		}
	}
	check("endpoint-a", "10.0.0.5:443", "report-3", now.Add(-time.Hour))
	check("endpoint-b", "10.0.0.6:443", "report-4", now.Add(-72*time.Hour))
	rows, err := st.CertificateReport(ctx, tenantA, now, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.CertificateReportRow{}
	for _, row := range rows {
		got[row.Name] = row
	}
	if len(rows) != 2 || got["live.example.test"].State != "active" || got["revoked-served.example.test"].State != "revoked, still served" ||
		len(got["revoked-served.example.test"].Places) != 1 {
		t.Fatalf("report %+v, want the live certificate and the revoked one that a recent check sees served, once each", rows)
	}
}

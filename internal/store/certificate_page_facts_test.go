// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A page shows the answer of the needs-action rule, so the answer for one certificate has to be
// the answer of the list that the same rule filters.
func TestCertificatesNeedingActionAgreesWithTheList(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	// An EST client that renewed a moment ago, and one that has not asked again although the end
	// of its certificate is near.
	fresh := f.add(renewalCert{label: "fresh", name: "fresh.test", key: "protocol-issue:est:fresh", protocol: "est", start: now.Add(-time.Hour), life: 72 * time.Hour})
	late := f.add(renewalCert{label: "late", name: "late.test", key: "protocol-issue:est:late", protocol: "est", start: now.Add(-60 * time.Hour), life: 72 * time.Hour})

	got, err := f.st.CertificatesNeedingAction(t.Context(), tenantA, []string{fresh, late}, now)
	if err != nil {
		t.Fatal(err)
	}
	if got[fresh] || !got[late] {
		t.Fatalf("needs action = %v; want only the late certificate", got)
	}
	listed := f.needingAction(tenantA, now)
	if len(listed) != 1 || listed[0] != "late" {
		t.Fatalf("the list names %v; want only late", listed)
	}

	// Somebody recorded a certificate without its dates. The page that lists it still answers.
	const undated = "0d0d0d0d-0000-4000-8000-0000000000bb"
	if err := f.st.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return f.st.ApplyCertificateRecordedTx(t.Context(), tx, store.Certificate{ID: undated, TenantID: tenantA,
			Subject: "CN=undated.test", Fingerprint: fmt.Sprintf("%064x", 998), Serial: "998", Source: "import", CreatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.st.CertificatesNeedingAction(t.Context(), tenantA, []string{undated, late}, now); err != nil || got[undated] || !got[late] {
		t.Fatalf("needs action with an undated certificate = %v, %v; want only the late one", got, err)
	}
}

func TestCertificateSuccessorsFollowsReplacesID(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	old := f.add(renewalCert{label: "old", name: "dev.test", key: "protocol-issue:est:1", protocol: "est", start: now.Add(-2 * time.Hour)})
	notAfter := now.Add(70 * time.Hour)
	start := now.Add(-time.Hour)
	next := "0c0c0c0c-0000-4000-8000-0000000000aa"
	ctx := t.Context()
	if err := f.st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return f.st.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
			ID: next, TenantID: tenantA, Subject: "dev.test", SANs: []string{"dev.test"}, Fingerprint: fmt.Sprintf("%064x", 999), Serial: "999",
			EnrollmentProtocol: "est", Source: "protocol:est", IssuanceIdempotencyKey: "protocol-issue:est:2", ReplacesID: &old,
			NotBefore: &start, NotAfter: &notAfter, CreatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	got, err := f.st.CertificateSuccessors(ctx, tenantA, []string{old, next})
	if err != nil {
		t.Fatal(err)
	}
	if got[old] != next || got[next] != "" {
		t.Fatalf("successors = %v; want %s replaced by %s", got, old, next)
	}
	f.wantStatus("old", "superseded")
}

func TestIssuedByTrstctlCoversEnrollments(t *testing.T) {
	for name, c := range map[string]store.Certificate{
		"enrollment": {EnrollmentProtocol: "est", IssuanceIdempotencyKey: "protocol-issue:est:x"},
		"lifecycle":  {IssuanceEventID: "e"},
	} {
		if !c.IssuedByTrstctl() {
			t.Errorf("%s: trstctl issued it", name)
		}
	}
	if (store.Certificate{Source: "discovery:scan"}).IssuedByTrstctl() {
		t.Error("a discovered certificate is not issued by trstctl")
	}
}

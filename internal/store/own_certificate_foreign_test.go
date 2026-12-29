// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"
)

// A cluster controller's report names an object of that cluster. It does not make a certificate
// that trstctl never issued its own at any address.
func TestAControllerReportDoesNotClaimAForeignCertificate(t *testing.T) {
	f := newRenewalFleet(t)
	ctx, now := t.Context(), time.Now().UTC().Truncate(time.Microsecond)
	id := f.add(renewalCert{label: "foreign", name: "login.bank.test", source: "discovery:network", start: now.Add(-24 * time.Hour), life: 300 * 24 * time.Hour})
	c, err := f.st.GetCertificate(ctx, tenantA, id)
	if err != nil {
		t.Fatal(err)
	}
	f.reportFromCluster(tenantA, c.Fingerprint, "any-request", "any-object")
	own, err := f.st.OwnCertificateAt(ctx, tenantA, c.Fingerprint, "203.0.113.9:443", now)
	if err != nil {
		t.Fatal(err)
	}
	if own.IdentityID != "" || own.RenewedByClient {
		t.Fatalf("a reported foreign certificate is claimed: %+v", own)
	}
}

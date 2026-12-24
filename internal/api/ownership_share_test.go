// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// One assignment answers for a certificate and every place discovery found it, whichever of
// them the owner was given to.
func TestShareCertificateOwnersByFingerprint(t *testing.T) {
	const fp = "AB12"
	items := []nhiInventoryItem{
		{ID: "certificate/c1", Kind: "certificate", Source: "certificate_inventory", Fingerprint: fp},
		{ID: "finding/f1", Kind: "certificate", Source: "discovery_finding", Fingerprint: "ab12", OwnerID: "team-b"},
		{ID: "finding/f2", Kind: "certificate", Source: "discovery_finding", Fingerprint: fp},
		{ID: "finding/f3", Kind: "certificate", Source: "discovery_finding", Fingerprint: "cd34"},
	}
	shareCertificateOwners(items)
	for _, item := range items[:3] {
		if item.OwnerID != "team-b" {
			t.Fatalf("%s owner = %q, want the owner given to one of its records", item.ID, item.OwnerID)
		}
	}
	if items[3].OwnerID != "" {
		t.Fatalf("an unrelated certificate took owner %q", items[3].OwnerID)
	}
	items[0].OwnerID = "team-a"
	items[1].OwnerID, items[2].OwnerID = "", ""
	shareCertificateOwners(items)
	if items[1].OwnerID != "team-a" || items[2].OwnerID != "team-a" {
		t.Fatalf("places took %q and %q, want the certificate's own owner", items[1].OwnerID, items[2].OwnerID)
	}
}

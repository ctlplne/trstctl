// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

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

// A certificate seen at an endpoint is named by its subject and its place.
func TestFindingDisplayNameNamesTheCertificateAndItsPlace(t *testing.T) {
	cert := store.DiscoveryFinding{Kind: "x509_certificate", Ref: "10.0.0.5:443"}
	if got := findingDisplayName(cert, map[string]any{"subject": "CN=billing.estate.test"}); got != "billing.estate.test at 10.0.0.5:443" {
		t.Fatalf("name = %q", got)
	}
	if got := findingDisplayName(cert, map[string]any{}); got != "10.0.0.5:443" {
		t.Fatalf("a certificate without a subject is named %q", got)
	}
	if got := findingDisplayName(store.DiscoveryFinding{Kind: "token", Ref: "ci/admin"}, map[string]any{"display_name": "CI admin token", "subject": "CN=x"}); got != "CI admin token" {
		t.Fatalf("a named finding is called %q", got)
	}
}

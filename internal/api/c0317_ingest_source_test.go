// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0317IngestSourceVocabularyAndIssuedProvenance proves an import cannot
// claim a reserved provenance label and cannot overwrite what an issuance
// recorded about its own certificate.
func TestC0317IngestSourceVocabularyAndIssuedProvenance(t *testing.T) {
	for _, bad := range []string{"issued", " Issued ", "discovery:tls", "cloud-aws", "protocol:acme", "pkisecret", "cbom:x", string(make([]byte, 65))} {
		if err := validateIngestSource(bad); err == nil {
			t.Errorf("source %q accepted", bad)
		}
	}
	for _, ok := range []string{"import", "spreadsheet", "legacy-scan"} {
		if err := validateIngestSource(ok); err != nil {
			t.Errorf("source %q refused: %v", ok, err)
		}
	}
	owner, other := "owner-a", "owner-b"
	issued := store.Certificate{OwnerID: &owner, DeploymentLocation: "web-1", Source: "issued", IssuanceEventID: "evt"}
	gotOwner, loc, src := preserveIssuedProvenance(issued, &other, "attacker", "import")
	if gotOwner == nil || *gotOwner != owner || loc != "web-1" || src != "issued" {
		t.Fatalf("issued row provenance overwritten: %v %q %q", gotOwner, loc, src)
	}
	observed := store.Certificate{OwnerID: &owner, Source: "import"}
	gotOwner, loc, src = preserveIssuedProvenance(observed, &other, "edge", "import")
	if *gotOwner != other || loc != "edge" {
		t.Fatalf("an observed row must accept the new observation: %v %q %q", gotOwner, loc, src)
	}
}

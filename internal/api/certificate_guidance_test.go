// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestKnownCertificateAssignmentExampleRoundTrips(t *testing.T) {
	owner := "team \"west\"\nreview"
	cert := store.Certificate{ID: "leaf\\one\""}
	var out certificateResponse
	markAlreadyKnown(&out, cert, owner)
	message, example, ok := strings.Cut(out.OwnerChange, "\n")
	if !ok || !strings.Contains(message, "trstctl-cli owners assign -f assignment.json") {
		t.Fatalf("missing command or example in %q", out.OwnerChange)
	}
	var assignment ownershipAssignmentRequest
	if err := json.Unmarshal([]byte(example), &assignment); err != nil {
		t.Fatal(err)
	}
	if assignment.OwnerID != owner || len(assignment.InventoryIDs) != 1 || assignment.InventoryIDs[0] != "certificate/"+cert.ID ||
		assignment.Reason == "" || assignment.CertificateOnly || assignment.Preview {
		t.Fatalf("incorrect assignment: %+v", assignment)
	}
}

func TestFirstIssuanceCommandIsSeparateFromTheIdentityName(t *testing.T) {
	identity := store.Identity{ID: "73b812ea-6489-4d87-84b3-d8e18f455678", Name: "shop's \"leaf\"\nsecond line"}
	detail := firstIssuanceRuleHint(identity)
	message, command, ok := strings.Cut(detail, "\n")
	if !ok || !strings.Contains(message, "several certificate rules") || !strings.Contains(message, "shop's") ||
		!strings.Contains(message, "profile_name") || !strings.Contains(message, "reason") ||
		command != "trstctl-cli identities profile "+identity.ID+" -f profile.json" {
		t.Fatalf("the identity name or punctuation reached the command line: %q", detail)
	}
}

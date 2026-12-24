// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

// A ceremony that was approved for one set of settings and is used with another says which
// setting differs, with both values, instead of "purpose mismatch".
func TestChangedCASettingsNamesTheSettingThatDiffers(t *testing.T) {
	approved := api.CASpec{CommonName: "Documentation Root CA", TTLSeconds: 315360000, SignatureAlgorithm: "ECDSA-P256", MaxPathLen: 1}
	changed := approved
	changed.CommonName = "Documentation Root CA 2"
	changed.PermittedDNSDomains = []string{"b.example", "a.example"}

	got := changedCASettings(reviewedCASettings(approved), reviewedCASettings(changed))
	if len(got) != 2 ||
		!strings.Contains(got[0], `the common name was "Documentation Root CA" when it was approved and is "Documentation Root CA 2" now`) ||
		!strings.Contains(got[1], `the permitted DNS domains was "" when it was approved and is "a.example, b.example" now`) {
		t.Fatalf("changed settings = %q", got)
	}
	if same := changedCASettings(reviewedCASettings(approved), reviewedCASettings(approved)); len(same) != 0 {
		t.Fatalf("identical settings differ: %q", same)
	}
	reordered := approved
	reordered.ExtendedKeyUsages = []string{"serverAuth", "clientAuth"}
	other := approved
	other.ExtendedKeyUsages = []string{"clientAuth", "serverAuth"}
	if same := changedCASettings(reviewedCASettings(reordered), reviewedCASettings(other)); len(same) != 0 {
		t.Fatalf("the order of a list is a difference: %q", same)
	}
	if none := changedCASettings("", reviewedCASettings(changed)); len(none) != 0 {
		t.Fatalf("a ceremony that kept no settings names some: %q", none)
	}
}

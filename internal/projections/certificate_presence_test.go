// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A replacement at an address names both certificates and the address, and names each certificate once.
func TestCertificatePresenceReplacedByScanIsValidated(t *testing.T) {
	old, by := strings.Repeat("a", 64), strings.Repeat("b", 64)
	change := store.CertificateReplacedByScan{Fingerprint: old, Address: "10.0.0.1:443", By: by}
	event := projections.CertificatePresenceChanged{RunID: "11111111-1111-1111-1111-111111111111",
		ReplacedByScan: []store.CertificateReplacedByScan{change}}
	if err := projections.ValidateCertificatePresenceChanged(event); err != nil {
		t.Fatalf("a complete replacement is refused: %v", err)
	}
	for name, bad := range map[string]projections.CertificatePresenceChanged{
		"no address":   {RunID: event.RunID, ReplacedByScan: []store.CertificateReplacedByScan{{Fingerprint: old, By: by}}},
		"no successor": {RunID: event.RunID, ReplacedByScan: []store.CertificateReplacedByScan{{Fingerprint: old, Address: change.Address}}},
		"named twice":  {RunID: event.RunID, NotFound: []string{old}, ReplacedByScan: event.ReplacedByScan},
	} {
		if err := projections.ValidateCertificatePresenceChanged(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

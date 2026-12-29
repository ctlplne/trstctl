// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestCertificatePresenceLimitCountsAllLists(t *testing.T) {
	event := projections.CertificatePresenceChanged{RunID: "11111111-1111-1111-1111-111111111111"}
	if err := projections.ValidateCertificatePresenceChanged(event); err == nil {
		t.Fatal("an empty change was accepted")
	}
	for i := 0; i < projections.MaxCertificatePresenceChanges-3; i++ {
		event.NotFound = append(event.NotFound, fmt.Sprintf("%064x", i))
	}
	event.Replaced = []string{strings.Repeat("a", 64)}
	event.InUse = []string{strings.Repeat("b", 64)}
	event.ReplacedByScan = []store.CertificateReplacedByScan{{
		Fingerprint: strings.Repeat("c", 64), Address: "10.0.0.1:443", By: strings.Repeat("d", 64),
	}}
	if err := projections.ValidateCertificatePresenceChanged(event); err != nil {
		t.Fatalf("an event at the limit was refused: %v", err)
	}
	event.InUse = append(event.InUse, strings.Repeat("e", 64))
	if err := projections.ValidateCertificatePresenceChanged(event); err == nil {
		t.Fatal("a change one over the combined limit was accepted")
	}
}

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

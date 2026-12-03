// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"testing"
)

// C0390: a vendor-named validation record must stay under the validated name.
func TestC0390VendorDCVRecordIsBoundToIdentifier(t *testing.T) {
	s := &upstreamACMEDNS01Solver{automation: &servedACMEDNS01Automation{}}
	for _, tc := range []struct{ name, identifier, record, value string }{
		{"other host", "app.example.com", "_acme-challenge.victim.example.com", "v"},
		{"apex", "app.example.com", "example.com", "v"},
		{"spf at base", "app.example.com", "app.example.com", "v"},
		{"no underscore", "app.example.com", "www.app.example.com", "v"},
		{"sibling suffix", "app.example.com", "_x.xapp.example.com", "v"},
		{"long value", "app.example.com", "_dnsauth.app.example.com", strings.Repeat("a", 256)},
		{"control byte", "app.example.com", "_dnsauth.app.example.com", "a\nb"},
	} {
		_, err := s.publishTXT(context.Background(), "tenant", tc.identifier, tc.record, tc.value)
		if err == nil || !strings.Contains(err.Error(), "vendor's validation") {
			t.Errorf("%s: publishTXT err = %v, want a vendor-record refusal", tc.name, err)
		}
	}
	for _, ok := range []string{"_dnsauth.app.example.com", "_AbC123.app.example.com.", "_a.b.app.example.com"} {
		if _, err := boundVendorDCVRecord("app.example.com", ok, "token-value"); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
}

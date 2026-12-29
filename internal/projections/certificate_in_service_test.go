// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/projections"
)

// The event names each certificate once, by its full fingerprint, and at least one.
func TestCertificateInServiceAgainNamesEachCertificateOnce(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for name, tc := range map[string]struct {
		pl projections.CertificateInServiceAgain
		ok bool
	}{
		"restored and superseded": {projections.CertificateInServiceAgain{Restored: a, Superseded: []string{b}}, true},
		"superseded only":         {projections.CertificateInServiceAgain{Superseded: []string{b}}, true},
		"nothing":                 {projections.CertificateInServiceAgain{}, false},
		"named twice":             {projections.CertificateInServiceAgain{Restored: a, Superseded: []string{a}}, false},
		"short":                   {projections.CertificateInServiceAgain{Restored: "abc"}, false},
	} {
		if err := projections.ValidateCertificateInServiceAgain(tc.pl); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

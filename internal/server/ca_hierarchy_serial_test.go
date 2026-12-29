// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A serial number whose first byte starts with a zero digit keeps that zero in the authority
// answers, as it does in the certificate list: the store keeps the number without it.
func TestAuthorityAnswersKeepTheLeadingZeroOfTheSerial(t *testing.T) {
	for stored, want := range map[string]string{
		"0abc":             "0abc",
		"abc":              "0abc",
		"6f1e2d3c4b5a":     "6f1e2d3c4b5a",
		"5f1e2d3c4b5a6":    "05f1e2d3c4b5a6",
		"not a hex serial": "not a hex serial",
	} {
		if got := authorityResponse(store.CAAuthority{Serial: stored}).Serial; got != want {
			t.Errorf("authority serial %q is shown as %q, want %q", stored, got, want)
		}
	}
}

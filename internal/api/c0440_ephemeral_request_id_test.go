// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// TestC0440EphemeralRequestIDIsAPlainIdentifier proves markup and control
// characters cannot ride a request_id into an approval message.
func TestC0440EphemeralRequestIDIsAPlainIdentifier(t *testing.T) {
	for _, id := range []string{"a\nb", "x <!channel>", "*bold*", "a|b", "a&b", "", strings.Repeat("a", 129), "a b"} {
		if ephemeralRequestIDOK(id) {
			t.Errorf("request_id %q was accepted", id)
		}
	}
	for _, id := range []string{"req-1", "deploy:42@ci", "0b1f4c2e-aaaa.v2_x"} {
		if !ephemeralRequestIDOK(id) {
			t.Errorf("request_id %q was refused", id)
		}
	}
	_, err := ephemeralCredentialRequestFromJSON(ephemeralCredentialJSON{RequestID: "bad id\n", Method: "m"})
	if ae, ok := err.(*apiError); !ok || ae.status != 400 {
		t.Fatalf("request with a hostile request_id: err = %v, want 400", err)
	}
}

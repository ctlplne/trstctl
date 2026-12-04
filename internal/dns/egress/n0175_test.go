// SPDX-License-Identifier: BUSL-1.1

package egress

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/netsec"
)

// N0175: provider credentials never go to a public host over plain http.
func TestN0175PublicHTTPEndpointRefused(t *testing.T) {
	opts := netsec.SafeClientOptions{}
	if err := Validate("webhook", json.RawMessage(`{"endpoint":"http://dns.example.com/hook"}`), opts); err == nil {
		t.Fatal("http endpoint on a public host accepted")
	}
	if err := Validate("webhook", json.RawMessage(`{"endpoint":"https://8.8.8.8/hook"}`), opts); err != nil {
		t.Fatalf("https public endpoint refused: %v", err)
	}
}

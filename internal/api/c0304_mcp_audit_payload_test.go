// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
)

// TestC0304MCPAuditPayloadIsValidJSONForControlCharacters proves a caller-chosen
// reason holding a control character still yields a well-formed audit payload.
func TestC0304MCPAuditPayloadIsValidJSONForControlCharacters(t *testing.T) {
	for _, reason := range []string{"bell\a", "del\x7f", "tab\t", "quote\"\\"} {
		payload := mcpAuditPayload(map[string]any{"caller": "svc", "tool": "t", "reason": reason})
		if !json.Valid(payload) {
			t.Fatalf("payload for %q is not valid JSON: %s", reason, payload)
		}
		var got map[string]string
		if err := json.Unmarshal(payload, &got); err != nil || got["reason"] != reason {
			t.Fatalf("payload for %q lost the reason: %s (%v)", reason, payload, err)
		}
	}
}

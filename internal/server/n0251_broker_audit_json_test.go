// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"
)

func TestN0251BrokerAuditPayloadStaysValidJSONWithControlCharacters(t *testing.T) {
	hostile := "agent\x01\"\\\n "
	b := brokerAuditJSON(struct {
		AgentID string `json:"agent_id"`
		Reason  string `json:"reason"`
	}{hostile, "denied\x00"})
	if !json.Valid(b) {
		t.Fatalf("payload is not valid JSON: %q", b)
	}
	var got map[string]string
	if err := json.Unmarshal(b, &got); err != nil || got["agent_id"] != hostile {
		t.Fatalf("agent_id did not round trip: %v %v", got, err)
	}
}

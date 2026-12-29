// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

// The folders a host agent reports are an optional field of every heartbeat version with an executor
// census, stay bounded, and never ask for a version that the last release does not know.
func TestHeartbeatHostRootsAreAnOptionalBoundedField(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	beat := func(roots ...string) AgentHeartbeat {
		return AgentHeartbeat{ID: "a", Agent: "a", Version: "1", Status: "active",
			Executors: &AgentExecutorCensus{Version: "1", Kinds: []AgentExecutorKind{}, HostRoots: roots}}
	}
	if err := ValidateAgentHeartbeat(AgentHeartbeatExecutorCensusSchemaVersion, tenant, beat("/etc/ssl", "/srv/certs")); err != nil {
		t.Fatalf("a bounded list at v4 was refused: %v", err)
	}
	if err := validateAgentHeartbeatHostRoots(beat(strings.Repeat("a", AgentHostRootMaxBytes+1))); err == nil {
		t.Fatal("an oversized folder was accepted")
	}
	many := make([]string, AgentHostRootsMax+1)
	for i := range many {
		many[i] = "/r"
	}
	if err := validateAgentHeartbeatHostRoots(beat(many...)); err == nil {
		t.Fatal("too many folders were accepted")
	}
	wire, err := json.Marshal(beat("/etc/ssl"))
	if err != nil {
		t.Fatal(err)
	}
	for version := AgentHeartbeatExecutorCensusSchemaVersion; version <= AgentHeartbeatRelayEgressSchemaVersion; version++ {
		event := events.Event{Type: EventAgentHeartbeat, TenantID: tenant, SchemaVersion: version, Data: wire}
		if err := events.ValidateRegisteredEventPayload(event); err != nil {
			t.Fatalf("privacy shape of v%d refuses host folders: %v", version, err)
		}
	}
}

// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"strings"
	"testing"
)

// The folders a host agent reports belong to schema v9 and stay bounded.
func TestHeartbeatHostRootsBelongToTheirSchemaVersion(t *testing.T) {
	beat := func(roots ...string) AgentHeartbeat {
		return AgentHeartbeat{Executors: &AgentExecutorCensus{Version: "1", Kinds: []AgentExecutorKind{}, HostRoots: roots}}
	}
	if err := validateAgentHeartbeatHostRoots(AgentHeartbeatHostRootsSchemaVersion, beat("/etc/ssl", "/srv/certs")); err != nil {
		t.Fatalf("a bounded list at v9 was refused: %v", err)
	}
	if err := validateAgentHeartbeatHostRoots(AgentHeartbeatRelayEgressSchemaVersion, beat("/etc/ssl")); err == nil {
		t.Fatal("v8 carried host folders")
	}
	if err := validateAgentHeartbeatHostRoots(AgentHeartbeatRelayEgressSchemaVersion, beat()); err != nil {
		t.Fatalf("an older agent that reports none must change nothing: %v", err)
	}
	if err := validateAgentHeartbeatHostRoots(AgentHeartbeatHostRootsSchemaVersion, beat(strings.Repeat("a", AgentHostRootMaxBytes+1))); err == nil {
		t.Fatal("an oversized folder was accepted")
	}
	many := make([]string, AgentHostRootsMax+1)
	for i := range many {
		many[i] = "/r"
	}
	if err := validateAgentHeartbeatHostRoots(AgentHeartbeatHostRootsSchemaVersion, beat(many...)); err == nil {
		t.Fatal("too many folders were accepted")
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/transport"
)

// C0250: the control plane holds a reported MCP command to a program name, so
// an older agent that sent a whole command line cannot put a credential in the
// event log, and accepts the field names the agent now reports for one.
func TestMCPFindingCommandIsAProgramNameC0250(t *testing.T) {
	finding := func(command, fields string) transport.InventoryFinding {
		return transport.InventoryFinding{Kind: agentdiscovery.FindingKindMCPServer, Metadata: map[string]string{
			"command": command, "credential_fields": fields, "credential_values": "not_collected"}}
	}
	if err := validateAgentMCPServerFinding(agentdiscovery.SourceMCPClientConfig, finding("npx", "command:arg:--api-key,command:env:API_TOKEN")); err != nil {
		t.Fatalf("a program name with command credential fields was refused: %v", err)
	}
	for _, command := range []string{"npx -y srv --api-key=sk-123", "env TOKEN=abc node", "a/b"} {
		if err := validateAgentMCPServerFinding(agentdiscovery.SourceMCPClientConfig, finding(command, "")); err == nil {
			t.Errorf("command %q accepted", command)
		}
	}
}

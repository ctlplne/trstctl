// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/store"
)

func TestServedGraphKeepsUnmappedAgentFindingVisible(t *testing.T) {
	h := newRoleHarness(t, []string{mtls.AgentRoleHost})
	ctx := t.Context()
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "graph-test", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(map[string]string{
		"workload": "unmapped-service", "target": "service-edge", "agent_id": agentRowID(h.tenant, h.agent),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, recorded, rejected, err := h.srv.orch.RecordAgentInventory(ctx, h.tenant, h.agent, agentRowID(h.tenant, h.agent),
		"service-dependency", []store.DiscoveryFinding{{Kind: "service_dependency", Ref: "service-edge", Metadata: metadata}})
	if err != nil || recorded != 1 || rejected != 0 {
		t.Fatalf("record agent observation: recorded=%d rejected=%d err=%v", recorded, rejected, err)
	}
	built, err := graph.Build(ctx, h.store, h.tenant)
	if err != nil {
		t.Fatalf("build tenant graph: %v", err)
	}
	visible := false
	for _, node := range built.Nodes() {
		if node.Attrs["discovery_ref"] == "service-edge" {
			visible = true
			if node.Attrs["diagnostic"] == "" {
				t.Fatalf("unmapped observation has no diagnostic: %+v", node)
			}
		}
	}
	if !visible {
		t.Fatal("unmapped observation is absent from the graph")
	}
	for _, edge := range built.Edges() {
		if edge.Type == graph.EdgeConnectsTo {
			t.Fatalf("unmapped observation created a dependency edge: %+v", edge)
		}
	}
}

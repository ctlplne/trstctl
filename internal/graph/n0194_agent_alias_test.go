// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// N0194: a free-form broker agent_id never aliases another principal's name in
// the access graph; the attested subject still does.
func TestN0194AgentIDDoesNotAliasAPrincipal(t *testing.T) {
	g := New()
	principals := principalIndex{}
	c := store.GraphCertificate{ID: "c1", BrokerIssuance: &store.BrokerIssuance{AgentID: "ci-service-token", Subject: "spiffe://agent/1"}}
	node := certificateNode(c)
	node.ID = credentialID("cert", c.ID)
	g.AddNode(node)
	addAIAgents(g, []store.GraphCertificate{c}, principals, time.Now())
	if got := principals.node(g, "ci-service-token"); got == "aiagent:ci-service-token" {
		t.Fatalf("a service principal named like an agent_id resolved to the agent node %q", got)
	}
	if got := principals.node(g, "spiffe://agent/1"); got != "aiagent:ci-service-token" {
		t.Fatalf("the attested subject resolved to %q", got)
	}
}

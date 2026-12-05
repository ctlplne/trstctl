// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestAUD64ServiceDependencyFindingFailsClosed(t *testing.T) {
	t.Parallel()
	base := store.DiscoveryFinding{
		ID:       "finding-a",
		SourceID: "source-7",
		Kind:     serviceDependencyFindingKind,
		Ref:      "lb-edge",
		Metadata: json.RawMessage(`{"workload":"checkout-service","target":"lb-edge","protocol":"https"}`),
	}
	for name, mutate := range map[string]func(*store.DiscoveryFinding){
		"malformed metadata": func(f *store.DiscoveryFinding) { f.Metadata = json.RawMessage(`{`) },
		"missing workload":   func(f *store.DiscoveryFinding) { f.Metadata = json.RawMessage(`{"target":"lb-edge"}`) },
		"mismatched target": func(f *store.DiscoveryFinding) {
			f.Metadata = json.RawMessage(`{"workload":"checkout-service","target":"other"}`)
		},
		"unmapped workload": func(f *store.DiscoveryFinding) {
			f.Metadata = json.RawMessage(`{"workload":"missing","target":"lb-edge"}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			finding := base
			mutate(&finding)
			if handled, err := addServiceDependencyFinding(New(), finding, map[string]string{"checkout-service": "owner-a"}); !handled || err == nil {
				t.Fatalf("handled=%t err=%v, want handled fail-closed error", handled, err)
			}
		})
	}
	if handled, err := addServiceDependencyFinding(New(), base, map[string]string{"checkout-service": ""}); !handled || err == nil {
		t.Fatalf("ambiguous workload handled=%t err=%v, want handled fail-closed error", handled, err)
	}

	// The reporting host carries a credential the workload's owner owns, so the
	// agent's report is an observation of a workload it runs (N0156).
	base.Metadata = json.RawMessage(`{"workload":"checkout-service","target":"lb-edge","protocol":"https","host":"app-1.example.test"}`)
	g := New()
	g.AddNode(Node{ID: "wl:owner-a", Kind: KindWorkload, Name: "checkout-service"})
	g.AddNode(Node{ID: "cert:checkout", Kind: KindCredential, Name: "checkout"})
	g.AddNode(Node{ID: "res:app-1.example.test:8443", Kind: KindResource, Name: "app-1.example.test:8443"})
	g.AddEdge(Edge{From: "wl:owner-a", To: "cert:checkout", Type: EdgeOwns})
	g.AddEdge(Edge{From: "cert:checkout", To: "res:app-1.example.test:8443", Type: EdgeDeployedTo})
	handled, err := addServiceDependencyFinding(g, base, map[string]string{"checkout-service": "owner-a"})
	if err != nil || !handled {
		t.Fatalf("valid service dependency handled=%t err=%v", handled, err)
	}
	neighbors := g.Neighbors("wl:owner-a", EdgeConnectsTo)
	if len(neighbors) != 1 || neighbors[0].ID != "res:lb-edge" {
		t.Fatalf("CONNECTS_TO neighbors = %+v, want lb-edge", neighbors)
	}
	var connects []Edge
	for _, edge := range g.Edges() {
		if edge.Type == EdgeConnectsTo {
			connects = append(connects, edge)
		}
	}
	if len(connects) != 1 || connects[0].Source != "discovery source source-7" || connects[0].Confidence != "observed" {
		t.Fatalf("CONNECTS_TO evidence = %+v, want discovery source and observed confidence", connects)
	}
}

// An agent can name any workload of its tenant. A dependency it reports for a
// workload whose owner has nothing deployed on that agent's host is kept as
// the agent's claim: listed, labeled, and followed by no traversal (N0156).
func TestN0156DependencyForAWorkloadNotOnTheReportingHostIsAgentAsserted(t *testing.T) {
	t.Parallel()
	owners := map[string]string{"checkout-service": "owner-a", "billing-service": "owner-b"}
	build := func() *Graph {
		g := New()
		g.AddNode(Node{ID: "wl:owner-a", Kind: KindWorkload, Name: "checkout-service"})
		g.AddNode(Node{ID: "wl:owner-b", Kind: KindWorkload, Name: "billing-service"})
		g.AddNode(Node{ID: "cert:checkout", Kind: KindCredential, Name: "checkout"})
		g.AddNode(Node{ID: "res:app-1.example.test", Kind: KindResource, Name: "app-1.example.test"})
		g.AddEdge(Edge{From: "wl:owner-a", To: "cert:checkout", Type: EdgeOwns})
		g.AddEdge(Edge{From: "cert:checkout", To: "res:app-1.example.test", Type: EdgeDeployedTo})
		return g
	}
	report := func(workload, host string) store.DiscoveryFinding {
		metadata, err := json.Marshal(map[string]string{"workload": workload, "target": "ledger-db", "host": host})
		if err != nil {
			t.Fatal(err)
		}
		return store.DiscoveryFinding{ID: "finding-" + workload, SourceID: "source-7",
			Kind: serviceDependencyFindingKind, Ref: "ledger-db", Metadata: metadata}
	}
	for name, tc := range map[string]struct{ workload, host, owner string }{
		"another owner's workload":            {"billing-service", "app-1.example.test", "wl:owner-b"},
		"its owner's workload from elsewhere": {"checkout-service", "app-1.example.test.attacker.test", "wl:owner-a"},
		"no host on the report":               {"checkout-service", "", "wl:owner-a"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := build()
			if handled, err := addServiceDependencyFinding(g, report(tc.workload, tc.host), owners); !handled || err != nil {
				t.Fatalf("handled=%t err=%v", handled, err)
			}
			if got := g.Neighbors(tc.owner, EdgeConnectsTo); len(got) != 0 {
				t.Fatalf("an asserted dependency is traversable: %+v", got)
			}
			if got := g.IncomingNeighbors("res:ledger-db", EdgeConnectsTo); len(got) != 0 {
				t.Fatalf("an asserted dependency counts as a dependent: %+v", got)
			}
			for _, edge := range g.Edges() {
				if edge.Type == EdgeConnectsTo {
					t.Fatalf("an asserted dependency is among the established edges: %+v", edge)
				}
			}
			asserted := g.AssertedEdges()
			if len(asserted) != 1 || asserted[0].From != tc.owner || asserted[0].To != "res:ledger-db" ||
				asserted[0].Confidence != ConfidenceAgentAsserted {
				t.Fatalf("asserted edges = %+v, want the labeled claim", asserted)
			}
		})
	}

	// The same relationship established by a report from the owner's own host
	// replaces the claim.
	g := build()
	for _, host := range []string{"elsewhere.example.test", "app-1.example.test"} {
		if _, err := addServiceDependencyFinding(g, report("checkout-service", host), owners); err != nil {
			t.Fatal(err)
		}
	}
	if got := g.Neighbors("wl:owner-a", EdgeConnectsTo); len(got) != 1 || got[0].ID != "res:ledger-db" {
		t.Fatalf("an established dependency is missing: %+v", got)
	}
	if got := g.AssertedEdges(); len(got) != 0 {
		t.Fatalf("an established dependency is still listed as a claim: %+v", got)
	}
}

func TestAUD64IncomingOwnerTraversalMatchesProductionDirection(t *testing.T) {
	t.Parallel()
	g := New()
	g.AddNode(Node{ID: "wl:owner-a", Kind: KindWorkload, Name: "payments-team"})
	g.AddNode(Node{ID: "cred:a", Kind: KindCredential, Name: "payments-cert"})
	g.AddEdge(Edge{From: "wl:owner-a", To: "cred:a", Type: EdgeOwns})
	owners := g.IncomingNeighbors("cred:a", EdgeOwns)
	if len(owners) != 1 || owners[0].ID != "wl:owner-a" {
		t.Fatalf("incoming owners = %+v, want workload owner", owners)
	}
	if reversed := g.Neighbors("cred:a", EdgeOwns); len(reversed) != 0 {
		t.Fatalf("credential has reversed outgoing OWNS neighbors: %+v", reversed)
	}
}

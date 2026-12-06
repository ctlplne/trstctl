// SPDX-License-Identifier: BUSL-1.1

package graph_test

import (
	"fmt"
	"reflect"
	"testing"

	"trstctl.com/trstctl/internal/graph"
)

// N0237: Reach must give exactly the affected set BlastRadius gives, for every
// node, including through shared hubs, cycles, excluded edge types and edges
// to nodes that do not exist. It only leaves the evidence paths out.
func TestN0237ReachMatchesBlastRadiusWithoutPaths(t *testing.T) {
	g := graph.New()
	add := func(id string, kind graph.NodeKind) { g.AddNode(graph.Node{ID: id, Kind: kind}) }
	add("res:hub", graph.KindResource)
	for i := 0; i < 20; i++ {
		cert := fmt.Sprintf("cert:%02d", i)
		add(cert, graph.KindCredential)
		g.AddEdge(graph.Edge{From: cert, To: "res:hub", Type: graph.EdgeDeployedTo})
		asset := fmt.Sprintf("crypto:%02d", i)
		add(asset, graph.KindCryptoAsset)
		g.AddEdge(graph.Edge{From: "res:hub", To: asset, Type: graph.EdgeDeployedTo})
	}
	add("wl:a", graph.KindWorkload)
	g.AddEdge(graph.Edge{From: "wl:a", To: "cert:00", Type: graph.EdgeOwns})
	g.AddEdge(graph.Edge{From: "crypto:00", To: "wl:a", Type: graph.EdgeDeployedTo}) // a cycle
	add("ts:candidate", graph.KindResource)
	g.AddEdge(graph.Edge{From: "cert:01", To: "ts:candidate", Type: graph.EdgeTrustCandidate}) // not walked by default
	g.AddEdge(graph.Edge{From: "cert:02", To: "res:missing", Type: graph.EdgeDeployedTo})      // no such node

	for _, n := range append(g.Nodes(), graph.Node{ID: "absent"}) {
		want := g.BlastRadius(n.ID)
		got := g.Reach(n.ID)
		if got.Paths != nil {
			t.Fatalf("%s: Reach built %d paths", n.ID, len(got.Paths))
		}
		if !reflect.DeepEqual(got.Node, want.Node) || !reflect.DeepEqual(got.Affected, want.Affected) {
			t.Fatalf("%s: Reach affected %d nodes, BlastRadius %d", n.ID, len(got.Affected), len(want.Affected))
		}
		if len(got.ByKind) != len(want.ByKind) {
			t.Fatalf("%s: kinds differ", n.ID)
		}
		for kind, nodes := range want.ByKind {
			if !reflect.DeepEqual(got.ByKind[kind], nodes) {
				t.Fatalf("%s: %s nodes differ", n.ID, kind)
			}
		}
	}
	if got := g.Reach("cert:05"); len(got.ByKind[graph.KindCryptoAsset]) != 20 || len(got.ByKind[graph.KindResource]) != 1 {
		t.Fatalf("cert:05 reaches %d crypto assets and %d resources", len(got.ByKind[graph.KindCryptoAsset]), len(got.ByKind[graph.KindResource]))
	}
}

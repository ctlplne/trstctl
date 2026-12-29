// SPDX-License-Identifier: BUSL-1.1

package risk

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/store"
)

type countingReacher struct {
	g     *graph.Graph
	walks int
}

func (c *countingReacher) Reach(id string) graph.Impact { c.walks++; return c.g.Reach(id) }

// N0237: scoring a credential and ranking it by impact used to walk the graph
// three times. reachOnce answers the second question from the first walk, and
// gives the same scores as asking the graph each time.
func TestN0237OneWalkPerCredential(t *testing.T) {
	g := exposureGraph()
	now := time.Now()
	cert := func(id string) store.Certificate { return store.Certificate{ID: id, Subject: id} }

	once := &reachOnce{g: g}
	for _, id := range []string{"c1", "c2", "c1"} {
		direct := scoreCertificate(g, cert(id), now, false)
		viaOnce := scoreCertificate(once, cert(id), now, false)
		if direct.Exposure != viaOnce.Exposure || direct.Score != viaOnce.Score {
			t.Fatalf("%s: scores differ: %+v vs %+v", id, direct, viaOnce)
		}
		want := contextualPriority(direct, g.Reach(direct.GraphNodeID), now)
		got := contextualPriority(viaOnce, once.Reach(viaOnce.GraphNodeID), now)
		if want.BlastRadius != got.BlastRadius || want.ResourceBlastRadius != got.ResourceBlastRadius || want.ContextualScore != got.ContextualScore {
			t.Fatalf("%s: priorities differ", id)
		}
	}

	// The memo itself asks its source once per credential, however often it
	// is asked in a row, and again when the credential changes.
	counter := &countingReacher{g: g}
	memo := &reachOnce{g: counter}
	for _, id := range []string{"cert:c1", "cert:c1", "cert:c1", "cert:c2", "cert:c2", "cert:c1"} {
		memo.Reach(id)
	}
	if counter.walks != 3 {
		t.Fatalf("%d walks for three runs of credentials, want 3", counter.walks)
	}
}

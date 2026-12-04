// SPDX-License-Identifier: BUSL-1.1

package engine_test

import (
	"bytes"
	"context"
	"testing"

	"trstctl.com/trstctl/internal/agentid/reach/engine"
)

// C0282: the default watermark names the graph's content, so inventory that
// changes after a tenant's first resolution is seen by the next one instead of
// the engine serving its first graph for the life of the process.
func TestC0282ContentWatermarkNeverServesAnOlderGraph(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	first, err := engine.GraphWatermark(fixtureGraph())
	if err != nil {
		t.Fatal(err)
	}
	same, _ := engine.GraphWatermark(fixtureGraph())
	if first == "" || first != same {
		t.Fatalf("two builds of one inventory have watermarks %q and %q", first, same)
	}
	changed := fixtureGraph()
	changed.AddNode(nodeWithSensitivity("res:extra", "restricted"))
	changed.AddEdge(edge("cred:cert-payments", "res:extra"))
	second, _ := engine.GraphWatermark(changed)
	if second == first {
		t.Fatal("a graph with a new restricted resource kept the old watermark")
	}
	relabelled := fixtureGraph()
	relabelled.AddNode(nodeWithSensitivity("res:lb-edge", "restricted"))
	if wm, _ := engine.GraphWatermark(relabelled); wm == first {
		t.Fatal("a relabelled resource kept the old watermark")
	}
	if _, err := engine.GraphWatermark(nil); err == nil {
		t.Fatal("a missing graph was watermarked")
	}

	// The engine, fed content watermarks the way the store source produces
	// them, resolves against the new inventory on the next call.
	src := newStaticGraphSource()
	src.set(tenant, fixtureGraph(), first)
	e := engine.NewEngine(src)
	before, wm1, err := e.Resolve(context.Background(), paymentsRequest(tenant))
	if err != nil {
		t.Fatal(err)
	}
	src.set(tenant, changed, second)
	after, wm2, err := e.Resolve(context.Background(), paymentsRequest(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if wm1 != first || wm2 != second || bytes.Equal(before.Digest(), after.Digest()) {
		t.Fatalf("the second resolution did not see the changed inventory (watermarks %q, %q)", wm1, wm2)
	}
}

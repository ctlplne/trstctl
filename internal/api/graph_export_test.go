// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/graph"
)

// graphResponse is the full credential graph for a tenant.
type graphResponse struct {
	Nodes []graph.Node `json:"nodes"`
	Edges []graph.Edge `json:"edges"`
	// AccessOmitted (G1-L2): the caller holds graph:read but not access:read,
	// so the access side — people, roles, AI agents and the tokens, sessions
	// and leases they hold — is left out of this graph and of every graph
	// route's answer.
	AccessOmitted bool `json:"access_omitted,omitempty"`
}

func (r graphResponse) writeTo(w io.Writer) error {
	return graph.WriteExport(w, slices.Values(r.Nodes), slices.Values(r.Edges), r.AccessOmitted)
}

type graphExportRecorder struct {
	bytes.Buffer
	largest int
	limit   int
}

func (r *graphExportRecorder) Write(b []byte) (int, error) {
	r.largest = max(r.largest, len(b))
	if r.limit > 0 && r.Len()+len(b) > r.limit {
		return 0, io.ErrClosedPipe
	}
	return r.Buffer.Write(b)
}

func TestGraphExportPreservesCompleteJSONInBoundedWrites(t *testing.T) {
	for _, size := range []int{0, 1, 128, 129, 1025} {
		for _, omit := range []bool{false, true} {
			export := graphResponse{Nodes: []graph.Node{}, Edges: []graph.Edge{}, AccessOmitted: omit}
			for i := range size {
				id := fmt.Sprintf("node-%04d", i)
				export.Nodes = append(export.Nodes, graph.Node{ID: id, Name: "<service>\n\"owned\"", Kind: graph.KindCredential, Attrs: map[string]string{"tenant": "A&B", "location": "\\host"}})
				export.Edges = append(export.Edges, graph.Edge{From: id, To: "issuer", Type: graph.EdgeIssued, Actions: []string{"read", "audit"}})
			}
			want, err := json.Marshal(export)
			if err != nil {
				t.Fatal(err)
			}
			var got graphExportRecorder
			if err := export.writeTo(&got); err != nil || !bytes.Equal(want, got.Bytes()) {
				t.Fatalf("size=%d omitted=%v response differs: %v", size, omit, err)
			}
			if size == 1025 && got.largest > len(want)/4 {
				t.Fatalf("complete inventory buffered in a %d-byte write for a %d-byte export", got.largest, len(want))
			}
		}
	}
}

func TestGraphExportStopsOnWriterFailure(t *testing.T) {
	w := &graphExportRecorder{limit: 20}
	err := (graphResponse{Nodes: []graph.Node{{ID: "certificate", Kind: graph.KindCredential}}}).writeTo(w)
	if !errors.Is(err, io.ErrClosedPipe) || json.Valid(w.Bytes()) {
		t.Fatalf("broken stream reported a complete graph: %v", err)
	}
}

type graphShortWriter struct {
	calls   int
	shortAt int
}

func (w *graphShortWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.shortAt {
		return len(p) - 1, nil
	}
	return len(p), nil
}

func TestGraphExportDetectsShortFramingWrites(t *testing.T) {
	for _, size := range []int{0, 129} {
		response := graphResponse{Nodes: make([]graph.Node, size), Edges: make([]graph.Edge, size)}
		for _, omitted := range []bool{false, true} {
			response.AccessOmitted = omitted
			var complete graphShortWriter
			if err := response.writeTo(&complete); err != nil {
				t.Fatal(err)
			}
			for call := 1; call <= complete.calls; call++ {
				w := &graphShortWriter{shortAt: call}
				if err := response.writeTo(w); !errors.Is(err, io.ErrShortWrite) || w.calls != call {
					t.Errorf("size=%d omitted=%v short write %d: got %d writes and %v", size, omitted, call, w.calls, err)
				}
			}
		}
	}
}

func TestGraphExportListsEstablishedThenAssertedRelationships(t *testing.T) {
	g := graph.New()
	for _, id := range []string{"z", "a", "m"} {
		g.AddNode(graph.Node{ID: id, Kind: graph.KindResource, Name: id})
	}
	for _, e := range []graph.Edge{
		{From: "z", To: "a", Type: graph.EdgeConnectsTo, Confidence: graph.ConfidenceAgentAsserted},
		{From: "m", To: "a", Type: graph.EdgeConnectsTo, Confidence: graph.ConfidenceAgentAsserted},
		{From: "a", To: "z", Type: graph.EdgeConnectsTo, Confidence: graph.ConfidenceAgentAsserted},
		{From: "m", To: "a", Type: graph.EdgeConnectsTo, Confidence: "observed"},
		{From: "z", To: "m", Type: graph.EdgeGrantsAccess, Actions: []string{"read", "audit"}},
	} {
		g.AddEdge(e)
	}
	for _, omit := range []bool{false, true} {
		expected := graphResponse{Nodes: g.Nodes(), Edges: append(g.Edges(), g.AssertedEdges()...), AccessOmitted: omit}
		want, err := json.Marshal(expected)
		if err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if err := graph.WriteExport(&got, g.OrderedNodes(), g.ListedEdges(), omit); err != nil || !bytes.Equal(got.Bytes(), want) {
			t.Fatalf("omitted=%v: export differs from the complete inventory: %v", omit, err)
		}
	}
}

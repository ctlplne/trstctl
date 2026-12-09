// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"testing"

	"trstctl.com/trstctl/internal/graph"
)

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

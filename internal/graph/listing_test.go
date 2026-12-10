// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"
	"time"
)

func TestListingMergesFrozenInventoryInWireOrder(t *testing.T) {
	base, full := New(), New()
	for i := range 333 {
		n := Node{ID: fmt.Sprintf("node-%04d", i), Kind: KindCredential, Attrs: map[string]string{"source": "initial"}}
		base.AddNode(n)
		full.AddNode(n)
		e := Edge{From: n.ID, To: "root", Type: EdgeIssued}
		base.AddEdge(e)
		full.AddEdge(e)
	}
	entry, err := freezeInventory(t.Context(), exportBase{g: base}, maxListingBytes)
	if err != nil || entry == nil {
		t.Fatalf("freeze: %v", err)
	}
	dynamic := New()
	dynamic.baseInventory = &entry.index
	for _, id := range []string{"a", "node-0000", "node-0127", "node-0127a", "node-0128", "node-0256", "z"} {
		n := Node{ID: id, Kind: KindResource, Name: "<authorized> & fresh"}
		full.AddNode(n)
		dynamic.AddNode(n)
		for _, edge := range []Edge{{From: id, To: "root", Type: EdgeIssued, Confidence: ConfidenceAgentAsserted}, {From: id, To: "target", Type: EdgeConnectsTo, Confidence: ConfidenceAgentAsserted}} {
			dynamic.AddEdge(edge)
			full.AddEdge(edge)
		}
	}
	part, ok := dynamic.Node("node-0001")
	if !ok {
		t.Fatal("missing base node")
	}
	part.Attrs["source"] = "request"
	if original, _ := base.Node(part.ID); original.Attrs["source"] != "initial" {
		t.Fatal("request mutated shared node")
	}
	for _, omit := range []bool{false, true} {
		list := Listing{base: entry, graph: dynamic, omitAccess: omit}
		var got, want bytes.Buffer
		if err := list.WriteJSON(&got); err != nil {
			t.Fatal(err)
		}
		if err := WriteExport(&want, full.OrderedNodes(), full.ListedEdges(), omit); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Fatal("cached listing differs from full export")
		}
		var count shortListingWriter
		if err := list.WriteJSON(&count); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= count.calls; i++ {
			broken := shortListingWriter{shortAt: i}
			if err := list.WriteJSON(&broken); !errors.Is(err, io.ErrShortWrite) || broken.calls != i {
				t.Fatalf("write %d returned %v after %d calls", i, err, broken.calls)
			}
		}
	}
}

type shortListingWriter struct{ calls, shortAt int }

func (s *shortListingWriter) Write(b []byte) (int, error) {
	s.calls++
	if s.calls == s.shortAt {
		return len(b) - 1, nil
	}
	return len(b), nil
}

func TestListingLimitsAndIdleExpiration(t *testing.T) {
	b := exportBase{g: New()}
	b.g.AddNode(Node{ID: "workload"})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if entry, err := freezeInventory(ctx, b, maxListingBytes); entry != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled inventory: entry=%v err=%v", entry, err)
	}
	entry, err := freezeInventory(t.Context(), b, 1)
	if err != nil || entry != nil {
		t.Fatalf("oversized entry retained: %v", err)
	}
	b.g.AddEdge(Edge{From: "workload", To: "target", Type: EdgeGrantsAccess, Actions: []string{"audit"}})
	entry, err = freezeInventory(t.Context(), b, maxListingBytes)
	if err != nil || entry != nil {
		t.Fatalf("scoped inventory edge retained: %v", err)
	}
	var cache ListingCache
	first, next := &frozenInventory{}, &frozenInventory{}
	cache.publish(first, 10*time.Millisecond)
	cache.publish(next, time.Hour)
	time.Sleep(20 * time.Millisecond)
	if cache.snapshot() != next {
		t.Fatal("old deadline cleared newer inventory")
	}
	cache.publish(first, time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for cache.snapshot() != nil {
		if time.Now().After(deadline) {
			t.Fatal("idle API retained inventory")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestListingNeighborsMatchStandaloneAfterRequestEdits(t *testing.T) {
	base, full := New(), New()
	source := "workload:billing"
	for i := 257; i >= 0; i-- {
		id := fmt.Sprintf("credential:%03d/leaf", i)
		n := Node{ID: id, Kind: KindCredential, Attrs: map[string]string{"issuer": "regional"}}
		base.AddNode(n)
		full.AddNode(n)
		for _, kind := range []EdgeType{EdgeIssued, EdgeOwns, EdgeTrustCandidate} {
			e := Edge{From: source, To: id, Type: kind, Source: "inventory", Confidence: "authoritative"}
			base.AddEdge(e)
			full.AddEdge(e)
		}
	}
	unresolved := Edge{From: source, To: "not-yet-observed", Type: EdgeOwns}
	base.AddEdge(unresolved)
	full.AddEdge(unresolved)
	entry, err := freezeInventory(t.Context(), exportBase{g: base}, maxListingBytes)
	if err != nil || entry == nil {
		t.Fatalf("freeze: %v", err)
	}
	request := New()
	request.baseInventory = &entry.index
	for _, g := range []*Graph{request, full} {
		g.AddNode(Node{ID: "credential:128/leaf", Kind: KindResource, Name: "fresh evidence"})
		g.AddNode(Node{ID: unresolved.To, Kind: KindCredential})
		g.AddNode(Node{ID: "request-only", Kind: KindResource})
		g.AddEdge(Edge{From: source, To: "request-only", Type: EdgeGrantsAccess, Actions: []string{"read"}})
		g.AddEdge(Edge{From: source, To: "credential:128/leaf", Type: EdgeOwns, Actions: []string{"read"}})
		g.AddEdge(Edge{From: source, To: "credential:128/leaf", Type: EdgeIssued, Confidence: ConfidenceAgentAsserted})
		g.AddEdge(Edge{From: source, To: "credential:128/leaf", Type: EdgeGrantsAccess})
	}
	for _, filter := range [][]EdgeType{nil, {EdgeIssued}, {EdgeOwns, EdgeGrantsAccess}, {EdgeTrustCandidate}, {EdgeHolds}} {
		got, want := request.Neighbors(source, filter...), full.Neighbors(source, filter...)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("neighbors differ for %v", filter)
		}
	}
	if request.Size() != 2 || len(request.AssertedEdges()) != 0 {
		t.Fatalf("request retained %d established and %d asserted edges", request.Size(), len(request.AssertedEdges()))
	}
	for _, n := range request.Neighbors(source, EdgeOwns) {
		if n.Attrs != nil {
			n.Attrs["issuer"] = "request-only"
		}
	}
	if n, ok := base.Node("credential:127/leaf"); !ok || n.Attrs["issuer"] != "regional" {
		t.Fatal("neighbor lookup changed shared inventory")
	}
}

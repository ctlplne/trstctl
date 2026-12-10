// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// ListingCache retains at most one tenant's immutable inventory. Access and
// discovery are rebuilt on every request. An idle API drops its one entry.
type ListingCache struct {
	mu         sync.Mutex
	prepare    sync.Mutex
	current    *frozenInventory
	timer      *time.Timer
	generation uint64
}

const (
	listingLifetime = time.Minute
	maxListingBytes = 128 << 20
	maxListingNodes = 192 * 1024
	maxListingEdges = 400 * 1024
)

type frozenInventory struct {
	version *store.GraphInventoryVersion
	frozenListingData
}

// Everything reusable across requests is compared before two independently
// authorized database sessions may share this listing. Discovery, broker and
// access evidence remain request-local.
type frozenListingData struct {
	references   exportReferences
	index        listingIndex
	ids          []string
	offsets      []int
	nodes, edges [][]byte
}

// Listing represents the complete authorized result for a single request.
type Listing struct {
	base       *frozenInventory
	graph      *Graph
	omitAccess bool
}

func (c *ListingCache) snapshot() *frozenInventory {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

func (c *ListingCache) publish(entry *frozenInventory, lifetime time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.generation++
	generation := c.generation
	c.current = entry
	c.timer = time.AfterFunc(lifetime, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.generation == generation {
			c.current = nil
			c.timer = nil
		}
	})
}

// Build resolves the credential snapshot under tenant RLS before enriching it
// with the requesting principal's permitted sources and current access state.
func (c *ListingCache) Build(ctx context.Context, st *store.Store, tenantID string, opts BuildOptions) (*Listing, error) {
	findings, err := allDiscoveryFindings(ctx, st, tenantID)
	if err != nil {
		return nil, err
	}
	var data store.GraphListingInventory
	var entry *frozenInventory
	if needsCertificateDER(findings) {
		data.Inventory, err = st.ReadGraphCredentialInventory(ctx, tenantID, true, !opts.OmitAccess)
	} else {
		entry = c.snapshot()
		var previous *store.GraphInventoryVersion
		if entry != nil {
			previous = entry.version
		}
		data, err = st.ReadGraphListingInventory(ctx, tenantID, !opts.OmitAccess, previous)
	}
	if err != nil {
		return nil, err
	}
	var target *Graph
	var references exportReferences
	certificates := data.Broker
	if data.Reused {
		references = entry.references
	} else {
		base := makeExportBase(&data.Inventory, newListingGraph)
		target = base.g
		references = base.exportReferences
		certificates = data.Inventory.Certificates
		entry = nil
		if data.Version != nil && c.prepare.TryLock() {
			entry, err = c.prepareInventory(ctx, base, data.Version)
			if err != nil {
				return nil, err
			}
		}
	}
	if entry != nil {
		target = newListingGraph(0, 0)
		target.baseInventory = &entry.index
	}
	if err := addExportEvidence(ctx, st, tenantID, opts, findings, target, certificates, references); err != nil {
		return nil, err
	}
	return &Listing{base: entry, graph: target, omitAccess: opts.OmitAccess}, nil
}

func (c *ListingCache) prepareInventory(ctx context.Context, base exportBase, version *store.GraphInventoryVersion) (*frozenInventory, error) {
	defer c.prepare.Unlock()
	entry, err := freezeInventory(ctx, base, maxListingBytes)
	if err != nil || entry == nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entry.version = version
	if old := c.snapshot(); old != nil {
		combined := version.WithEquivalentListing(old.version, func() bool {
			return reflect.DeepEqual(&entry.frozenListingData, &old.frozenListingData)
		})
		if combined != version {
			entry = &frozenInventory{version: combined, frozenListingData: old.frozenListingData}
		}
	}
	c.publish(entry, listingLifetime)
	return entry, nil
}

// Serialize in blocks so a later dynamic node can replace or precede an
// inventory node without copying the entire document. No discovery records,
// DER certificates, broker grants or access-side bytes are retained.
func freezeInventory(ctx context.Context, base exportBase, byteLimit int) (*frozenInventory, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := base.g
	if g.Order() > maxListingNodes || g.Size() > maxListingEdges || len(g.asserted) > 0 {
		return nil, nil
	}
	f := &frozenInventory{frozenListingData: frozenListingData{
		references: base.exportReferences,
		ids:        make([]string, 0, g.Order()),
		offsets:    make([]int, 0, g.Order()),
	}}
	size := 0
	var block bytes.Buffer
	encoder := json.NewEncoder(&block)
	for node := range g.OrderedNodes() {
		f.ids = append(f.ids, node.ID)
		f.offsets = append(f.offsets, block.Len())
		if err := encoder.Encode(node); err != nil {
			return nil, err
		}
		if size+block.Len() > byteLimit {
			return nil, nil
		}
		block.Bytes()[block.Len()-1] = ','
		if len(f.ids)%graphExportBatchSize == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			f.nodes = append(f.nodes, bytes.Clone(block.Bytes()))
			size += block.Len()
			block.Reset()
		}
	}
	if block.Len() > 0 {
		f.nodes = append(f.nodes, bytes.Clone(block.Bytes()))
		size += block.Len()
	}
	for batch := range slices.Chunk(g.edges, graphExportBatchSize) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, edge := range batch {
			if len(edge.Actions) > 0 {
				return nil, nil
			}
		}
		data, err := json.Marshal(batch)
		if err != nil {
			return nil, err
		}
		size += len(data)
		if size > byteLimit {
			return nil, nil
		}
		f.edges = append(f.edges, data[1:len(data)-1])
	}
	f.index = newListingIndex(g)
	return f, nil
}

// Once encoded, a listing needs the original nodes for request-local enrichment,
// outgoing neighbors and an exact duplicate-edge check. Traversals use their own
// full graph. The index shares nodes and keeps just the two fields used by both
// relationship lookups.
type listingIndex struct {
	nodes map[string]Node
	out   map[string][]listingTarget
}

type listingTarget struct {
	to   string
	kind EdgeType
}

func compareListingTargets(a, b listingTarget) int {
	if order := cmp.Compare(a.to, b.to); order != 0 {
		return order
	}
	return cmp.Compare(a.kind, b.kind)
}

func newListingIndex(g *Graph) listingIndex {
	index := listingIndex{nodes: g.nodes, out: make(map[string][]listingTarget, len(g.out))}
	remaining := make([]listingTarget, len(g.edges))
	for from, indices := range g.out {
		targets := remaining[:len(indices):len(indices)]
		remaining = remaining[len(indices):]
		for i, at := range indices {
			e := g.edges[at]
			targets[i] = listingTarget{to: e.To, kind: e.Type}
		}
		slices.SortFunc(targets, compareListingTargets)
		index.out[from] = targets
	}
	return index
}

func (index *listingIndex) hasEdge(key relationship) bool {
	_, found := slices.BinarySearchFunc(index.out[key.from], listingTarget{to: key.to, kind: key.kind}, compareListingTargets)
	return found
}

// WriteJSON reports short writes even at a JSON delimiter. It visits cached
// blocks and the request's own records in exactly the ordinary export order.
func (l *Listing) WriteJSON(w io.Writer) error {
	if l.base == nil {
		return WriteExport(w, l.graph.OrderedNodes(), l.graph.ListedEdges(), l.omitAccess)
	}
	return writeGraphDocument(w, l.omitAccess, l.writeNodes, l.writeEdges)
}

func (l *Listing) writeEdges(parts *listingParts) error {
	for _, data := range l.base.edges {
		if err := parts.write(data); err != nil {
			return err
		}
	}
	var batch bytes.Buffer
	return writeGraphItems(parts, json.NewEncoder(&batch), &batch, l.graph.ListedEdges())
}

func (l *Listing) writeNodes(parts *listingParts) error {
	f := l.base
	next := 0
	writeThrough := func(end int) error {
		for next < end {
			block := f.nodes[next/graphExportBatchSize]
			stop := min(end, (next/graphExportBatchSize+1)*graphExportBatchSize)
			last := len(block)
			if stop < len(f.ids) && stop%graphExportBatchSize != 0 {
				last = f.offsets[stop]
			}
			if err := parts.write(block[f.offsets[next] : last-1]); err != nil {
				return err
			}
			next = stop
		}
		return nil
	}
	for node := range l.graph.OrderedNodes() {
		index, found := slices.BinarySearch(f.ids, node.ID)
		if err := writeThrough(index); err != nil {
			return err
		}
		if found {
			next++
		}
		data, err := json.Marshal(node)
		if err != nil {
			return err
		}
		err = parts.write(data)
		secret.Wipe(data)
		if err != nil {
			return err
		}
	}
	return writeThrough(len(f.ids))
}

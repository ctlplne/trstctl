// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"iter"
	"maps"
	"slices"
	"sort"
)

// NodeKind classifies a graph node. The inventory is modeled as workloads, the
// identities/credentials issued to them, the issuers that signed those
// credentials, and the resources the credentials reach (F21).
type NodeKind string

const (
	KindWorkload    NodeKind = "workload"     // a non-human principal (service, agent, app)
	KindCredential  NodeKind = "credential"   // a certificate, SSH key, secret, or token
	KindResource    NodeKind = "resource"     // a place a credential is deployed to or grants access to
	KindIssuer      NodeKind = "issuer"       // a CA or other authority that issues credentials
	KindCryptoAsset NodeKind = "crypto-asset" // an observed cryptographic usage (CBOM, F52)
	KindAttestation NodeKind = "attestation"  // a verified proof (hardware/cloud/platform) that justified an issuance (F30)
	// KindTrustStore is a discovered trust store — an OS/Java/NSS/browser
	// anchor set on some host (epic H1).
	//
	// A store is a node rather than an attribute on the host because the same
	// machine routinely carries several with DIFFERENT contents: the OS store,
	// a JVM's cacerts, Firefox's NSS DB. "Is this CA trusted on host X" has no
	// single answer, and modeling the store as a property of the host would
	// force one.
	KindTrustStore NodeKind = "trust-store"
	// KindPerson is a tenant member: a human who holds credentials, holds roles
	// and approves access (G1). Its ID is the member's subject.
	KindPerson NodeKind = "person"
	// KindRole is a tenant role a person holds (G1), or an agent capability
	// role an enrolled host agent's certificate carries (G1-L3, role_scope
	// "agent").
	KindRole NodeKind = "role"
	// KindAIAgent is an AI agent that trstctl's agent broker issued an
	// identity to (G1).
	KindAIAgent NodeKind = "ai-agent"
)

// EdgeType names a directed relationship. Direction is oriented so that impact
// flows From→To: compromising the From node puts the To node at risk. A node's
// forward-reachable set is therefore its blast radius.
type EdgeType string

const (
	EdgeIssued       EdgeType = "ISSUED"        // issuer → credential it signed
	EdgeOwns         EdgeType = "OWNS"          // workload → credential it holds/uses
	EdgeDeployedTo   EdgeType = "DEPLOYED_TO"   // credential → resource it is installed on
	EdgeGrantsAccess EdgeType = "GRANTS_ACCESS" // credential → resource it can authenticate to
	EdgeConnectsTo   EdgeType = "CONNECTS_TO"   // workload/resource → resource/workload it talks to
	// A retained certificate fact belongs to an exact lifecycle identity.
	// This historical binding does not assert what a listener is serving now.
	EdgeBoundToIdentity EdgeType = "BOUND_TO_IDENTITY"
	EdgeExhibits        EdgeType = "EXHIBITS" // resource → crypto asset it exhibits (CBOM, F52)
	// EdgeTrusts is trust-store → issuer whose anchor it contains (epic H1).
	//
	// Oriented store → issuer, matching the direction convention: an edge points
	// the way IMPACT travels. A compromised or rotated CA propagates to every
	// store holding its anchor, so following the graph outward from an issuer
	// answers "who breaks if this changes" — which is the question a rollover
	// or an incident actually asks.
	EdgeTrusts EdgeType = "TRUSTS"
	// EdgeTrustCandidate is a subject-only issuer correlation. It is visible in
	// graph/API/console evidence but excluded from default traversal and every
	// authoritative trust count. Callers must ask for this edge type explicitly.
	EdgeTrustCandidate EdgeType = "UNVERIFIED_TRUST_CANDIDATE"
	// EdgeHosts is resource → trust store located on it (epic H1).
	//
	// It is what turns "N stores" into "N stores across M hosts". Without it a
	// trust store would float free of the machine that has it, and the answer to
	// "where do I go to fix this" would be missing.
	EdgeHosts EdgeType = "HOSTS"
	// EdgeHasRole is person → tenant role the person holds (G1), or enrolled
	// host agent → agent role its certificate carries (G1-L3).
	EdgeHasRole EdgeType = "HAS_ROLE"
	// EdgeHolds is person, workload or AI agent → credential it holds: the
	// principal that received or was bound to the credential (G1).
	EdgeHolds EdgeType = "HOLDS"
	// EdgeKeyOf is stored private key → certificate whose public key it is
	// (A172-L3): whoever has the stored key can act as the certificate.
	EdgeKeyOf EdgeType = "KEY_OF"
	// EdgeApproved is person → credential whose issuance or activation the
	// person approved (G1). It is evidence, not impact: compromising an
	// approver does not compromise access already granted, so default traversal
	// and blast radius leave it out, as they do unverified trust candidates.
	EdgeApproved EdgeType = "APPROVED"
	// EdgeDelegated is person, workload or AI agent → AI agent it delegated
	// authority to (G1; populated from recorded delegations).
	EdgeDelegated EdgeType = "DELEGATED"
	// EdgeCanRead is role, person, workload or API token → secret scope whose
	// secrets it may read (G1-L4): a role or token holding secrets:read reads
	// the open scopes, and a restricted environment only its granted members.
	EdgeCanRead EdgeType = "CAN_READ"
	// EdgeContains is secret scope → stored secret in it (G1-L4).
	EdgeContains EdgeType = "CONTAINS"
)

// Node is a vertex in the credential graph. ID is the stable, unique key;
// Attrs carries non-indexed metadata (e.g. fingerprint, status, expiry) that
// Cypher WHERE clauses can filter on.
type Node struct {
	ID    string            `json:"id"`
	Kind  NodeKind          `json:"kind"`
	Name  string            `json:"name"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// Edge is a directed relationship between two nodes. Source tells an operator
// which tenant-scoped record produced the relationship; Confidence states how
// strongly that record establishes the link. Both are evidence labels, not
// authorization inputs, and are optional for backward compatibility with graph
// fixtures and callers that construct an in-memory graph directly.
type Edge struct {
	From       string   `json:"from"`
	To         string   `json:"to"`
	Type       EdgeType `json:"type"`
	Source     string   `json:"source,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	// Actions are what an access grant allows on its target when the record
	// that produced it names them: an agent broker scope's action (Q4-L3),
	// so "tool:inventory.read" grants read. Empty means the record names no
	// action, which is not the same as allowing none.
	Actions []string `json:"actions,omitempty"`
}

// EvidencePath is one deterministic, shortest, server-owned explanation for
// how a starting node reaches Target. Nodes includes both endpoints in travel
// order; Edges contains the relationship between each adjacent node pair.
// Returning the chain keeps consoles and SDKs from inventing risk paths from a
// flat affected-node list.
type EvidencePath struct {
	Target Node   `json:"target"`
	Nodes  []Node `json:"nodes"`
	Edges  []Edge `json:"edges"`
}

// Graph is an in-memory directed multigraph of the inventory. It is built once
// per query (cheaply, from the tenant's inventory) and is not safe for
// concurrent mutation; queries over a built graph are read-only.
type Graph struct {
	// baseInventory is set only on the request-local graph used to render a listing.
	// Traversals receive standalone graphs. The shared inventory is immutable.
	baseInventory *listingIndex
	nodes         map[string]Node
	out           map[string][]int // adjacency by source node ID
	in            map[string][]int // reverse adjacency by destination node ID
	// asserted holds relationships one party claimed without the record that
	// would bind the claim to it (ConfidenceAgentAsserted). They are kept for
	// display and never enter the adjacency a traversal walks.
	asserted map[relationship]Edge
	edges    []Edge               // insertion-deduplicated edge list
	seen     map[relationship]int // relationship → index in edges
}

// relationship keeps each endpoint opaque, including IDs containing separators.
type relationship struct {
	from string
	kind EdgeType
	to   string
}

// New returns an empty graph.
func New() *Graph {
	return newGraph(0, 0)
}

func newGraph(nodes, edges int) *Graph {
	g := newListingGraph(nodes, edges)
	g.in = make(map[string][]int)
	return g
}

// A complete HTTP listing writes edges in order and enriches outgoing
// relationships. Only traversal queries need a reverse index.
func newListingGraph(nodes, edges int) *Graph {
	return &Graph{
		nodes: make(map[string]Node, nodes),
		out:   map[string][]int{},
		seen:  make(map[relationship]int, edges),
		edges: make([]Edge, 0, edges),
	}
}

// AddNode inserts or replaces a node keyed by ID. It is idempotent.
func (g *Graph) AddNode(n Node) { g.nodes[n.ID] = n }

// ConfidenceAgentAsserted labels a relationship an agent reported about a
// workload nothing ties to that agent's host (N0156). A compromised agent can
// name any workload of its tenant, so such an edge is shown but takes no part
// in reachability, blast radius, crypto readiness or any ordering built on
// them: Edges, Neighbors and every traversal leave it out; AssertedEdges
// returns it.
const ConfidenceAgentAsserted = "agent-asserted"

// AssertedEdges returns the agent-asserted relationships, ordered by source,
// type and destination. They are evidence labels for a reader, never an input
// to a traversal.
func (g *Graph) AssertedEdges() []Edge {
	out := make([]Edge, 0, len(g.asserted))
	for _, e := range g.asserted {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].To < out[j].To
	})
	return out
}

// AddEdge inserts a directed edge. Duplicate (From,Type,To) edges are ignored,
// so building from an inventory that mentions a relationship twice is safe.
// A duplicate's actions join the edge's (Q4-L3): two scopes on one tool grant
// both actions, and a grant that names no action keeps the edge unnarrowed.
func (g *Graph) AddEdge(e Edge) {
	key := relationship{from: e.From, kind: e.Type, to: e.To}
	if g.baseInventory != nil {
		// Cached inventory edges are established and actionless. As in the
		// standalone graph, a duplicate grant cannot narrow one.
		if g.baseInventory.hasEdge(key) {
			return
		}
	}
	e.Actions = joinActions(nil, e.Actions)
	if e.Confidence == ConfidenceAgentAsserted {
		if _, established := g.seen[key]; !established {
			if g.asserted == nil {
				g.asserted = map[relationship]Edge{}
			}
			if _, dup := g.asserted[key]; !dup {
				g.asserted[key] = e
			}
		}
		return
	}
	// An established record of the same relationship replaces the claim.
	delete(g.asserted, key)
	if at, ok := g.seen[key]; ok {
		existing := g.edges[at].Actions
		if len(existing) == 0 {
			return // already names no action: nothing narrows it
		}
		merged := joinActions(existing, e.Actions)
		if len(e.Actions) == 0 {
			merged = nil
		}
		g.edges[at].Actions = merged
		return
	}
	at := len(g.edges)
	g.seen[key] = at
	g.edges = append(g.edges, e)
	g.out[e.From] = append(g.out[e.From], at)
	if g.in != nil {
		g.in[e.To] = append(g.in[e.To], at)
	}
}

// adjacentEdges copies a neighbor list for traversals that sort their own view.
func (g *Graph) adjacentEdges(indices []int) []Edge {
	edges := make([]Edge, len(indices))
	for i, at := range indices {
		edges[i] = g.edges[at]
	}
	return edges
}

// joinActions returns the sorted union of two action lists, nil when empty.
func joinActions(a, b []string) []string {
	if len(a)+len(b) == 0 {
		return nil
	}
	out := append(append(make([]string, 0, len(a)+len(b)), a...), b...)
	slices.Sort(out)
	return slices.Compact(out)
}

// Node returns the node with the given ID.
func (g *Graph) Node(id string) (Node, bool) {
	n, ok := g.nodes[id]
	if !ok && g.baseInventory != nil {
		n, ok = g.baseInventory.nodes[id]
		n.Attrs = maps.Clone(n.Attrs)
	}
	return n, ok
}

// Order is the number of nodes.
func (g *Graph) Order() int { return len(g.nodes) }

// Size is the number of distinct edges.
func (g *Graph) Size() int { return len(g.edges) }

// Nodes returns every node, sorted by ID.
func (g *Graph) Nodes() []Node {
	out := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// OrderedNodes visits the inventory by ID. Sorting only the keys lets the
// export send bounded batches without holding a second copy of every node.
func (g *Graph) OrderedNodes() iter.Seq[Node] {
	return func(yield func(Node) bool) {
		ids := slices.AppendSeq(make([]string, 0, len(g.nodes)), maps.Keys(g.nodes))
		slices.Sort(ids)
		for _, id := range ids {
			if !yield(g.nodes[id]) {
				return
			}
		}
	}
}

// ListedEdges visits established relationships in insertion order, followed by
// sorted agent assertions. Only the full inventory listing includes both.
func (g *Graph) ListedEdges() iter.Seq[Edge] {
	return func(yield func(Edge) bool) {
		for _, edge := range g.edges {
			if !yield(edge) {
				return
			}
		}
		for _, edge := range g.AssertedEdges() {
			if !yield(edge) {
				return
			}
		}
	}
}

// Edges returns every edge in insertion order.
func (g *Graph) Edges() []Edge {
	out := make([]Edge, len(g.edges))
	copy(out, g.edges)
	return out
}

// allows reports whether an edge of type t is permitted by the (possibly empty)
// type filter. An empty filter permits every authoritative impact type; an
// unverified candidate must be requested explicitly so default blast-radius
// traversal cannot turn a display-name similarity into an automation input, and
// an approval is evidence about a credential, not a path an attacker travels.
func allows(types []EdgeType, t EdgeType) bool {
	if len(types) == 0 {
		return t != EdgeTrustCandidate && t != EdgeApproved
	}
	for _, want := range types {
		if want == t {
			return true
		}
	}
	return false
}

// Neighbors returns the direct out-neighbors of a node, optionally restricted to
// the given edge types. Results are existing nodes only, sorted by ID.
func (g *Graph) Neighbors(id string, types ...EdgeType) []Node {
	var out []Node
	seen := map[string]bool{}
	collect := func(to string, kind EdgeType) {
		if !allows(types, kind) || seen[to] {
			return
		}
		if n, ok := g.Node(to); ok {
			seen[to] = true
			out = append(out, n)
		}
	}
	if g.baseInventory != nil {
		for _, target := range g.baseInventory.out[id] {
			collect(target.to, target.kind)
		}
	}
	for _, at := range g.out[id] {
		e := g.edges[at]
		collect(e.To, e.Type)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// IncomingNeighbors returns the direct predecessors of a node, optionally
// restricted to edge types. Production OWNS points workload → credential, so
// asking who owns a credential is an incoming-edge question. Keeping the
// reverse index beside the forward adjacency prevents consumers from reversing
// production edges in fixtures just to make attribution appear to work.
func (g *Graph) IncomingNeighbors(id string, types ...EdgeType) []Node {
	var out []Node
	seen := map[string]bool{}
	for _, at := range g.in[id] {
		e := g.edges[at]
		if !allows(types, e.Type) || seen[e.From] {
			continue
		}
		if n, ok := g.nodes[e.From]; ok {
			seen[e.From] = true
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// EvidencePaths returns one shortest path from from to every reachable node.
// Outgoing choices are sorted before breadth-first traversal, so equal-length
// alternatives produce stable evidence across rebuilds. Unverified trust
// candidates remain excluded unless the caller explicitly requests that type.
func (g *Graph) EvidencePaths(from string, types ...EdgeType) []EvidencePath {
	paths := make([]EvidencePath, 0)
	if _, ok := g.nodes[from]; !ok {
		return paths
	}

	visited := map[string]bool{from: true}
	queue := []string{from}
	predecessor := map[string]Edge{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		outgoing := g.adjacentEdges(g.out[cur])
		sort.Slice(outgoing, func(i, j int) bool {
			if outgoing[i].To != outgoing[j].To {
				return outgoing[i].To < outgoing[j].To
			}
			if outgoing[i].Type != outgoing[j].Type {
				return outgoing[i].Type < outgoing[j].Type
			}
			if outgoing[i].Source != outgoing[j].Source {
				return outgoing[i].Source < outgoing[j].Source
			}
			return outgoing[i].Confidence < outgoing[j].Confidence
		})
		for _, e := range outgoing {
			if !allows(types, e.Type) || visited[e.To] {
				continue
			}
			if _, ok := g.nodes[e.To]; !ok {
				continue
			}
			visited[e.To] = true
			predecessor[e.To] = e
			queue = append(queue, e.To)
		}
	}

	targetIDs := make([]string, 0, len(predecessor))
	for id := range predecessor {
		targetIDs = append(targetIDs, id)
	}
	sort.Strings(targetIDs)
	for _, targetID := range targetIDs {
		reverseNodes := []Node{g.nodes[targetID]}
		var reverseEdges []Edge
		for cursor := targetID; cursor != from; {
			edge := predecessor[cursor]
			reverseEdges = append(reverseEdges, edge)
			reverseNodes = append(reverseNodes, g.nodes[edge.From])
			cursor = edge.From
		}
		reverseNodesInPlace(reverseNodes)
		reverseEdgesInPlace(reverseEdges)
		paths = append(paths, EvidencePath{Target: g.nodes[targetID], Nodes: reverseNodes, Edges: reverseEdges})
	}
	return paths
}

// Reachable returns every node reachable from the start node by following
// out-edges transitively, excluding the start node itself. With one or more
// edge types it follows only those types. Results are sorted by ID.
func (g *Graph) Reachable(from string, types ...EdgeType) []Node {
	paths := g.EvidencePaths(from, types...)
	out := make([]Node, 0, len(paths))
	for _, path := range paths {
		out = append(out, path.Target)
	}
	return out
}

func reverseNodesInPlace(nodes []Node) {
	for left, right := 0, len(nodes)-1; left < right; left, right = left+1, right-1 {
		nodes[left], nodes[right] = nodes[right], nodes[left]
	}
}

func reverseEdgesInPlace(edges []Edge) {
	for left, right := 0, len(edges)-1; left < right; left, right = left+1, right-1 {
		edges[left], edges[right] = edges[right], edges[left]
	}
}

// Reaches reports whether to is forward-reachable from from. A node does not
// reach itself.
func (g *Graph) Reaches(from, to string) bool {
	if from == to {
		return false
	}
	for _, n := range g.Reachable(from) {
		if n.ID == to {
			return true
		}
	}
	return false
}

// Reach is BlastRadius without the evidence paths: the same affected set and
// grouping, from one breadth-first walk that builds no path and sorts no edge
// list. Scoring needs only the counts, and a path per reachable node for every
// credential is what made a risk report cost credentials times reach in
// memory (N0237). Paths is nil.
func (g *Graph) Reach(id string) Impact {
	imp := Impact{ByKind: map[NodeKind][]Node{}, Affected: []Node{}}
	start, ok := g.nodes[id]
	if !ok {
		return imp
	}
	imp.Node = start
	visited := map[string]bool{id: true}
	queue := []string{id}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, at := range g.out[cur] {
			e := g.edges[at]
			if !allows(nil, e.Type) || visited[e.To] {
				continue
			}
			n, ok := g.nodes[e.To]
			if !ok {
				continue
			}
			visited[e.To] = true
			queue = append(queue, e.To)
			imp.Affected = append(imp.Affected, n)
		}
	}
	sort.Slice(imp.Affected, func(i, j int) bool { return imp.Affected[i].ID < imp.Affected[j].ID })
	for _, n := range imp.Affected {
		imp.ByKind[n.Kind] = append(imp.ByKind[n.Kind], n)
	}
	return imp
}

// Impact is the result of a blast-radius query: every node affected if Node is
// compromised, both as a flat list and grouped by kind.
type Impact struct {
	Node     Node                `json:"node"`
	Affected []Node              `json:"affected"`
	ByKind   map[NodeKind][]Node `json:"by_kind"`
	Paths    []EvidencePath      `json:"paths"`
}

// BlastRadius computes the impact of compromising the given node: its full
// forward-reachable set (the downstream credentials, resources, and workloads
// put at risk), grouped by kind. The node itself is recorded in Impact.Node and
// excluded from the affected set.
func (g *Graph) BlastRadius(id string) Impact {
	imp := Impact{ByKind: map[NodeKind][]Node{}}
	if n, ok := g.nodes[id]; ok {
		imp.Node = n
	}
	imp.Paths = g.EvidencePaths(id)
	imp.Affected = make([]Node, 0, len(imp.Paths))
	for _, path := range imp.Paths {
		imp.Affected = append(imp.Affected, path.Target)
	}
	// A leaf has a real, successful answer: zero known affected nodes. Encode
	// that as [] instead of JSON null so every API client can iterate the result
	// without turning an ordinary zero-edge credential into a page crash.
	if imp.Affected == nil {
		imp.Affected = []Node{}
	}
	for _, n := range imp.Affected {
		imp.ByKind[n.Kind] = append(imp.ByKind[n.Kind], n)
	}
	return imp
}

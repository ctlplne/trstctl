// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"slices"
	"sort"
)

// Access questions over the built graph (G1): "who can reach this database?"
// and "how does this person reach it?". Both read the same edges as blast
// radius, walked backward or between two named nodes, so the answer an
// operator gets is the relationship evidence the graph already holds, never a
// list a console assembles on its own.

// AccessLink is one principal tied to a credential, with the edge that ties it:
// its type, the record that produced it and how strongly that record
// establishes it.
type AccessLink struct {
	Node Node `json:"node"`
	Edge Edge `json:"edge"`
}

// AccessGrant is one credential that reaches the target through an access
// grant, the principals that hold it and the people who approved it.
type AccessGrant struct {
	Credential Node `json:"credential"`
	// Grant is the credential's GRANTS_ACCESS edge on its path to the target.
	Grant Edge `json:"grant"`
	// Path runs from the credential to the target.
	Path      EvidencePath `json:"path"`
	Holders   []AccessLink `json:"holders"`
	Approvers []AccessLink `json:"approvers"`
	// Delegations are the DELEGATED links that handed authority to the
	// holders, nearest first, up to whoever started the chain (Q4, Q4-L4):
	// the person an agent or a chain-bound credential acts for.
	Delegations []AccessLink `json:"delegations"`
}

// maxDelegationDepth bounds how far up a delegation chain an answer walks.
const maxDelegationDepth = 16

// AccessCoverage states which of trstctl's records the access answer is built
// from and what it cannot see, so an empty answer is never read as proof that
// nobody has access.
type AccessCoverage struct {
	Sources    []string `json:"sources"`
	NotCovered []string `json:"not_covered"`
	Note       string   `json:"note"`
}

// ReachersResult answers "who can reach this node?".
type ReachersResult struct {
	Target Node `json:"target"`
	// Action is the action the answer is for, when one was asked (Q4-L3).
	Action string `json:"action,omitempty"`
	// Reachers is every node whose compromise reaches Target along the graph's
	// impact edges: the reverse of blast radius.
	Reachers []Node              `json:"reachers"`
	ByKind   map[NodeKind][]Node `json:"by_kind"`
	// Paths holds one shortest path per reacher; each starts at the reacher
	// (Nodes[0]) and ends at Target.
	Paths []EvidencePath `json:"paths"`
	// Access lists the credentials that reach Target through an access grant,
	// with who holds each one and who approved it.
	Access   []AccessGrant  `json:"access"`
	Coverage AccessCoverage `json:"coverage"`
}

// Coverage is the fixed statement of what step 1 of the access graph sees.
func Coverage() AccessCoverage {
	return AccessCoverage{
		Sources: []string{
			"tenant members and their roles",
			"API tokens and machine sessions (access to the trstctl API)",
			"PAM sessions to databases and hosts, with the approvals they consumed",
			"dynamic-secret leases and who requested each (G1-L1)",
			"the grants, roles or policies a lease's login holds inside PostgreSQL, MySQL, MongoDB, Redis, Kubernetes, GCP, Azure and AWS targets, as the leader last read them (G2)",
			"AI agents issued identities by the agent broker, who asked for each identity, and the tools its scopes name with each scope's action (Q4-L3)",
			"AGID chain-bound credentials, the signed delegation chain each was issued under, and the tools and resources its leaf record passes on (Q4-L4)",
			"certificate issuance requests and who approved them",
			"the certificate, SSH key, deployment and discovery inventory",
			"selected AWS workload IAM policy models from verified native discovery runs, with imported evidence provenance",
			"natively verified AWS key absence and restrictive policy readback receipts over older captures",
		},
		NotCovered: []string{
			"permissions inside the target system for credentials other than dynamic-secret leases",
			"an AWS role's permission boundary, session, service control and resource policies; GCP folder, organization and resource-level grants; Azure resource role assignments; Kubernetes bindings to groups",
			"who requested a lease opened before requesters were recorded (G1-L1)",
			"access granted outside trstctl except explicitly captured AWS permission checks",
			"native AWS enforcement, unmodeled permissions, current session state and complete cloud logging coverage",
			"the action of an access grant other than an agent broker scope's: an answer for one action keeps every grant that names none",
		},
		Note: "An empty or partial answer is not proof that nobody has access: it covers only access trstctl granted or observed.",
	}
}

// ReverseEvidencePaths returns one shortest path from every node that reaches
// to, each ending at to. Incoming choices are sorted before the breadth-first
// walk, so equal-length alternatives are stable across rebuilds. The type
// filter works as in EvidencePaths.
func (g *Graph) ReverseEvidencePaths(to string, types ...EdgeType) []EvidencePath {
	return g.reverseEvidencePaths(to, "", types...)
}

// reverseEvidencePaths walks backward from to; with an action it crosses only
// the access grants that allow it (grantsAction).
func (g *Graph) reverseEvidencePaths(to, action string, types ...EdgeType) []EvidencePath {
	paths := make([]EvidencePath, 0)
	target, ok := g.nodes[to]
	if !ok {
		return paths
	}
	visited := map[string]bool{to: true}
	queue := []string{to}
	successor := map[string]Edge{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		incoming := g.adjacentEdges(g.in[cur])
		sort.Slice(incoming, func(i, j int) bool { return edgeLess(incoming[i], incoming[j]) })
		for _, e := range incoming {
			if !allows(types, e.Type) || visited[e.From] || !grantsAction(e, action) {
				continue
			}
			if _, ok := g.nodes[e.From]; !ok {
				continue
			}
			visited[e.From] = true
			successor[e.From] = e
			queue = append(queue, e.From)
		}
	}
	sources := make([]string, 0, len(successor))
	for id := range successor {
		sources = append(sources, id)
	}
	sort.Strings(sources)
	for _, source := range sources {
		nodes := []Node{g.nodes[source]}
		var edges []Edge
		for cursor := source; cursor != to; {
			edge := successor[cursor]
			edges = append(edges, edge)
			nodes = append(nodes, g.nodes[edge.To])
			cursor = edge.To
		}
		paths = append(paths, EvidencePath{Target: target, Nodes: nodes, Edges: edges})
	}
	return paths
}

// grantsAction says whether an edge counts toward an answer for action: an
// access grant that names its actions must name this one, and one that names
// none is kept, because trstctl cannot tell it is narrower (Q4-L3).
func grantsAction(e Edge, action string) bool {
	return action == "" || e.Type != EdgeGrantsAccess || len(e.Actions) == 0 || slices.Contains(e.Actions, action)
}

// edgeLess orders edges by their far endpoints, type and evidence so
// traversals choose among equal-length alternatives deterministically.
func edgeLess(a, b Edge) bool {
	if a.From != b.From {
		return a.From < b.From
	}
	if a.To != b.To {
		return a.To < b.To
	}
	if a.Type != b.Type {
		return a.Type < b.Type
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.Confidence != b.Confidence {
		return a.Confidence < b.Confidence
	}
	return slices.Compare(a.Actions, b.Actions) < 0
}

// PathBetween returns the shortest evidence path from from to to along the
// default impact edges, and false when to is not reachable from from.
func (g *Graph) PathBetween(from, to string) (EvidencePath, bool) {
	if from == to {
		return EvidencePath{}, false
	}
	for _, path := range g.EvidencePaths(from) {
		if path.Target.ID == to {
			return path, true
		}
	}
	return EvidencePath{}, false
}

// WhoCanReach answers "who can reach this node?": every reacher with its path,
// and, for each credential whose path starts with an access grant, the
// principals holding it and the people who approved it. Every link carries the
// source and confidence of the record that produced it.
func (g *Graph) WhoCanReach(id string) ReachersResult {
	return g.WhoCanReachFor(id, "")
}

// WhoCanReachFor answers who can reach a node for one action (Q4-L3): an
// access grant that names its actions reaches only for those, and one that
// names none is kept. An empty action answers for any action.
func (g *Graph) WhoCanReachFor(id, action string) ReachersResult {
	out := ReachersResult{
		Action: action, ByKind: map[NodeKind][]Node{}, Reachers: []Node{}, Access: []AccessGrant{}, Coverage: Coverage(),
	}
	target, ok := g.nodes[id]
	if !ok {
		out.Paths = []EvidencePath{}
		return out
	}
	out.Target = target
	out.Paths = g.reverseEvidencePaths(id, action)
	for _, path := range out.Paths {
		reacher := path.Nodes[0]
		out.Reachers = append(out.Reachers, reacher)
		out.ByKind[reacher.Kind] = append(out.ByKind[reacher.Kind], reacher)
		if reacher.Kind != KindCredential || len(path.Edges) == 0 || path.Edges[0].Type != EdgeGrantsAccess {
			continue
		}
		holders := g.incomingLinks(reacher.ID, EdgeHolds, EdgeOwns)
		out.Access = append(out.Access, AccessGrant{
			Credential: reacher, Grant: path.Edges[0], Path: path,
			Holders:     holders,
			Approvers:   g.incomingLinks(reacher.ID, EdgeApproved),
			Delegations: g.delegationLinks(holders),
		})
	}
	return out
}

// delegationLinks walks DELEGATED edges up from the holders, nearest first,
// each link once, at most maxDelegationDepth hops.
func (g *Graph) delegationLinks(holders []AccessLink) []AccessLink {
	out := []AccessLink{}
	seen := map[string]bool{}
	frontier := make([]string, 0, len(holders))
	for _, h := range holders {
		frontier = append(frontier, h.Node.ID)
	}
	for depth := 0; depth < maxDelegationDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, id := range frontier {
			for _, link := range g.incomingLinks(id, EdgeDelegated) {
				key := link.Edge.From + "\x00" + link.Edge.To
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, link)
				next = append(next, link.Node.ID)
			}
		}
		frontier = next
	}
	return out
}

// incomingLinks returns the existing nodes pointing at id over the given edge
// types, each with its edge, ordered by node ID and then edge.
func (g *Graph) incomingLinks(id string, types ...EdgeType) []AccessLink {
	out := []AccessLink{}
	for _, at := range g.in[id] {
		e := g.edges[at]
		if !allows(types, e.Type) {
			continue
		}
		if n, ok := g.nodes[e.From]; ok {
			out = append(out, AccessLink{Node: n, Edge: e})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Node.ID != out[j].Node.ID {
			return out[i].Node.ID < out[j].Node.ID
		}
		return edgeLess(out[i].Edge, out[j].Edge)
	})
	return out
}

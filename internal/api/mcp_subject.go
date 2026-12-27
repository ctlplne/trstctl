// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/query"
	"trstctl.com/trstctl/internal/rca"
	"trstctl.com/trstctl/internal/store"
)

const (
	mcpSubjectMaxLength   = 256
	mcpBlastRadiusListed  = 50
	mcpIncidentEventLimit = 40
)

// mcpSubjectPrefixes turn the way an operator names an object into the graph's own
// node ID prefix: "certificate:<id>" is the node "cert:<id>".
var mcpSubjectPrefixes = []struct{ named, node string }{
	{"certificate:", "cert:"}, {"identity:", "id:"}, {"owner:", "wl:"}, {"issuer:", "iss:"}, {"target:", "res:"},
}

// mcpSubjectResolver resolves what a caller names to a node of the tenant's
// credential graph, under the caller's own permissions, and gathers the evidence
// the tool answers from. A certificate ID, an identity ID, a DNS name, a serial
// number, a fingerprint, a node ID or the exact name of a node all work.
func (a *API) mcpSubjectResolver(r *http.Request, principal authz.Principal) mcpserver.SubjectResolver {
	return func(ctx context.Context, tool, subject string) (mcpserver.SubjectResolution, error) {
		subject = strings.TrimSpace(subject)
		if subject == "" || len(subject) > mcpSubjectMaxLength {
			return mcpserver.SubjectResolution{}, nil
		}
		for _, surface := range mcpSubjectSurfaces(tool) {
			if err := authorizeAISurface(ctx, principal, surface, a.aiSurfaceGate(r, principal)); err != nil {
				if refusal := mcpSubjectRefusal(err, surface); refusal != "" {
					return mcpserver.SubjectResolution{Note: refusal}, nil
				}
				return mcpserver.SubjectResolution{}, err
			}
		}
		ctx, cancel := context.WithTimeout(ctx, costlyReadTimeout)
		defer cancel()
		g, err := graph.BuildWith(ctx, a.store, principal.TenantID, a.graphOptions(principal.TenantID, graph.BuildOptions{
			OmitAccess:     !principal.Can(authz.AccessRead, authz.Scope{TenantID: principal.TenantID}),
			IncludeSecrets: principal.Can(authz.SecretsRead, authz.Scope{TenantID: principal.TenantID}),
		}))
		if err != nil {
			return mcpserver.SubjectResolution{}, err
		}
		nodes, err := a.mcpSubjectNodes(ctx, g, principal.TenantID, subject)
		if err != nil || len(nodes) == 0 {
			return mcpserver.SubjectResolution{}, err
		}
		res := mcpserver.SubjectResolution{Matches: make([]mcpserver.SubjectMatch, 0, len(nodes))}
		for _, n := range nodes {
			res.Matches = append(res.Matches, mcpserver.SubjectMatch{ID: n.ID, Kind: string(n.Kind), Name: mcpQuoted(n.Name)})
		}
		if len(nodes) > 1 {
			return res, nil
		}
		if tool == "explain_incident" {
			res.Evidence, res.Note = a.mcpIncidentEvidence(r, nodes[0])
			res.Evidence = append(a.mcpRenewalFailureEvidence(r, principal, nodes[0]), res.Evidence...)
			return res, nil
		}
		res.Evidence = mcpBlastRadiusEvidence(g, nodes[0])
		return res, nil
	}
}

// mcpRenewalFailureEvidence puts the reason of a failed renewal first, when the subject
// is an identity that has one: "failed" alone does not explain an incident.
func (a *API) mcpRenewalFailureEvidence(r *http.Request, principal authz.Principal, node graph.Node) []rca.EvidenceItem {
	id, isIdentity := strings.CutPrefix(node.ID, "id:")
	if !isIdentity {
		return nil
	}
	m := &mcpAnswer{a: a, r: r, principal: principal}
	reason := m.renewalFailure(id)
	if reason == "" {
		return nil
	}
	return []rca.EvidenceItem{{
		Citation: "identity#" + id, Source: "identity", ID: id, Summary: "why the last renewal of this identity failed",
		Attributes: map[string]string{"renewal_failure": reason, mcpQuotedFieldsAttribute: "renewal_failure"},
	}}
}

// mcpSubjectSurfaces are the data surfaces a subject tool needs.
func mcpSubjectSurfaces(tool string) []query.Surface {
	if tool == "explain_incident" {
		return []query.Surface{query.SurfaceGraph, query.SurfaceLog}
	}
	return []query.Surface{query.SurfaceGraph}
}

// mcpSubjectRefusal says in words that the caller's token cannot read what the tool
// answers from. Any other error is a failure, not a refusal.
func mcpSubjectRefusal(err error, surface query.Surface) string {
	var denied *apiError
	if errors.Is(err, query.ErrForbidden) || (errors.As(err, &denied) && denied.status == http.StatusForbidden) {
		return fmt.Sprintf("This token cannot read the %s records this tool answers from, so nothing is returned.", surface)
	}
	return ""
}

// mcpSubjectNodes returns the graph nodes the text can mean: none when nothing by
// that name is known, one when it is clear, several when it is not. A name that
// belongs to one identity resolves to the identity, which holds its certificates.
func (a *API) mcpSubjectNodes(ctx context.Context, g *graph.Graph, tenantID, subject string) ([]graph.Node, error) {
	text := subject
	for _, p := range mcpSubjectPrefixes {
		if len(text) > len(p.named) && strings.EqualFold(text[:len(p.named)], p.named) {
			text = p.node + text[len(p.named):]
			break
		}
	}
	if n, ok := g.Node(text); ok {
		return []graph.Node{n}, nil
	}
	bare := text
	for _, p := range mcpSubjectPrefixes {
		bare = strings.TrimPrefix(bare, p.node)
	}
	found, err := a.store.ResolveAuditAbout(ctx, tenantID, bare)
	if err != nil {
		return nil, err
	}
	identities, certificates := mcpAboutNodes(g, found)
	switch found.Matched {
	case store.AboutMatchedIdentity:
		return identities, nil
	case store.AboutMatchedCertificate, store.AboutMatchedSerial, store.AboutMatchedFingerprint:
		return certificates, nil
	case store.AboutMatchedName:
		if len(identities) == 1 {
			return identities, nil
		}
		return slices.Concat(identities, certificates), nil
	}
	var named []graph.Node
	for _, n := range g.Nodes() {
		if strings.EqualFold(strings.TrimSpace(n.Name), strings.TrimSpace(subject)) {
			named = append(named, n)
		}
	}
	slices.SortFunc(named, func(x, y graph.Node) int { return strings.Compare(x.ID, y.ID) })
	return named, nil
}

// mcpAboutNodes are the graph nodes of the identities and certificates a name or
// an ID resolved to. An object the graph does not hold, such as a secret the caller
// may not list, is left out.
func mcpAboutNodes(g *graph.Graph, found store.AuditAbout) (identities, certificates []graph.Node) {
	for _, id := range found.IdentityIDs {
		if n, ok := g.Node("id:" + id); ok {
			identities = append(identities, n)
		}
	}
	for _, c := range found.Certificates {
		if n, ok := g.Node("cert:" + c.ID); ok {
			certificates = append(certificates, n)
		}
	}
	return identities, certificates
}

// mcpBlastRadiusEvidence is what is affected if the node is compromised: a count by
// kind, then the nodes nearest first. Names are attributes, never part of a summary.
func mcpBlastRadiusEvidence(g *graph.Graph, node graph.Node) []rca.EvidenceItem {
	impact := g.BlastRadius(node.ID)
	kinds := make([]string, 0, len(impact.ByKind))
	for kind, nodes := range impact.ByKind {
		kinds = append(kinds, fmt.Sprintf("%s %d", kind, len(nodes)))
	}
	slices.Sort(kinds)
	summary := fmt.Sprintf("%d graph nodes are affected if node %s is compromised", len(impact.Affected), node.ID)
	if len(kinds) > 0 {
		summary += " (" + strings.Join(kinds, ", ") + ")"
	}
	items := []rca.EvidenceItem{{Citation: "graph#" + node.ID, Source: "graph", ID: node.ID, Summary: summary}}
	for i, path := range impact.Paths {
		if i == mcpBlastRadiusListed {
			items[0].Summary += fmt.Sprintf("; the %d nearest are listed", mcpBlastRadiusListed)
			break
		}
		target := path.Target
		items = append(items, rca.EvidenceItem{
			Citation: "graph#" + target.ID, Source: "graph", ID: target.ID,
			Summary: fmt.Sprintf("graph node %s of kind %s is reached over %d relationships", target.ID, target.Kind, len(path.Edges)),
			Attributes: map[string]string{
				"node_id": target.ID, "node_kind": string(target.Kind), "name": mcpQuoted(target.Name), mcpQuotedFieldsAttribute: "name",
			},
		})
	}
	return items
}

// mcpIncidentEvidence reads what the audit log recorded about the node, through the
// audit route with the caller's own credentials. The note says what could not be read.
func (a *API) mcpIncidentEvidence(r *http.Request, node graph.Node) ([]rca.EvidenceItem, string) {
	about := strings.TrimPrefix(strings.TrimPrefix(node.ID, "cert:"), "id:")
	var page mcpAuditPage
	err := a.mcpRead(r, "/api/v1/audit/events?window=latest&limit="+fmt.Sprint(mcpIncidentEventLimit)+"&about="+url.QueryEscape(about), &page)
	if err != nil {
		return nil, "The audit log could not be read with this token, so no events are listed."
	}
	items := make([]rca.EvidenceItem, 0, len(page.Events))
	for _, row := range page.Events {
		if row.Sequence == 0 {
			continue
		}
		attrs := mcpAuditAttributes(row)
		items = append(items, rca.EvidenceItem{
			Citation: fmt.Sprintf("log#%d", row.Sequence), Source: "log", ID: fmt.Sprint(row.Sequence), At: row.Time,
			Summary:    fmt.Sprintf("event %d of type %s was recorded", row.Sequence, attrs["event_type"]),
			Attributes: attrs,
		})
	}
	if len(items) == 0 {
		return nil, "No recorded event mentions this node."
	}
	return items, fmt.Sprintf("The %d most recent recorded events about this node are listed, oldest first.", len(items))
}

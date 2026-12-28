// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"slices"

	"trstctl.com/trstctl/internal/authz"
)

func (a *API) issuerMoveRoutes() []route {
	idPath := []param{pathUUID("id")}
	selector := []param{
		{name: "distrust_entry", typ: "string", desc: "certificates that match this distrust-list entry"},
		{name: "issuer", typ: "string", desc: "certificates with exactly this issuer name"},
		{name: "authority_id", typ: "string", desc: "certificates issued by this certificate authority of trstctl"},
	}
	issue := requiredTenantPermissions(authz.CertsIssue)
	review := requiredTenantPermissions(authz.CertsIssue, authz.CertsRead, authz.DiscoveryRead)
	return []route{
		{method: "GET", path: "/api/v1/lifecycle/issuer-moves/sites", opID: "listIssuerMoveSites", summary: "List where the certificates of one authority are installed: managed destinations, files that agent scans found, and sites that cannot be moved with the reason", handler: a.listIssuerMoveSitesGuarded, query: append(slices.Clone(selector), param{name: "cursor", typ: "string", desc: "next_cursor of the page before; a page holds up to 100 sites"}), resSchema: "IssuerSiteList", successCode: "200", perm: authz.CertsRead, alsoRequires: issuerMovePermissions()},
		{method: "POST", path: "/api/v1/lifecycle/issuer-moves/preview", opID: "previewIssuerMove", summary: "Review a move of one authority's certificates to another: each site's endpoint binding with its own preview, or why it cannot be moved. Changes nothing.", handler: a.previewIssuerMove, reqSchema: "IssuerMoveRequest", resSchema: "IssuerMovePreview", successCode: "200", readOnly: true, perm: authz.ConnectorsWrite, alsoRequires: review},
		{method: "POST", path: "/api/v1/lifecycle/issuer-moves", opID: "startIssuerMove", summary: "Start a reviewed move: create each site's endpoint binding with its checks and approvals. The same preview digest continues the same move.", handler: a.startIssuerMove, reqSchema: "IssuerMoveRequest", resSchema: "IssuerMove", successCode: "201", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: review},
		{method: "GET", path: "/api/v1/lifecycle/issuer-moves", opID: "listIssuerMoves", summary: "List moves, newest first: who started each, and how many sites were requested, wait for approval or failed when last run. Read one move for live progress.", handler: a.listIssuerMoves, resSchema: "IssuerMoveList", successCode: "200", perm: authz.ConnectorsRead},
		{method: "GET", path: "/api/v1/lifecycle/issuer-moves/{id}", opID: "getIssuerMove", summary: "Get one move and each site's progress: waiting for approval, issuing, installed, served, failed or rolled back", handler: a.getIssuerMove, pathParams: idPath, resSchema: "IssuerMove", successCode: "200", perm: authz.ConnectorsRead},
		{method: "POST", path: "/api/v1/lifecycle/issuer-moves/{id}/continue", opID: "continueIssuerMove", summary: "Continue a move after an approval, or try failed sites again. Only the person who reviewed it can.", handler: a.continueIssuerMove, pathParams: idPath, reqSchema: "IssuerMoveActionRequest", reqOptional: true, resSchema: "IssuerMove", successCode: "200", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: issue},
		{method: "POST", path: "/api/v1/lifecycle/issuer-moves/{id}/rollback", opID: "rollbackIssuerMove", summary: "Take installed sites of a move back: each gets the certificate it had, which is renewed from its CA as before; the new certificate is no longer renewed", handler: a.rollbackIssuerMove, pathParams: idPath, reqSchema: "IssuerMoveActionRequest", resSchema: "IssuerMove", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
		{method: "GET", path: "/api/v1/lifecycle/issuer-moves/{id}/leftovers", opID: "getIssuerMoveLeftovers", summary: "List what is left of a move to revoke: each site's certificate that nothing renews, and those a CA refused to revoke", handler: a.getIssuerMoveLeftovers, pathParams: idPath, resSchema: "IssuerMoveLeftovers", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: requiredTenantPermissions(authz.CertsRead)},
		{method: "POST", path: "/api/v1/lifecycle/issuer-moves/{id}/revoke-leftovers", opID: "revokeIssuerMoveLeftovers", summary: "Revoke every reviewed leftover certificate of a move at the CA that issued it", handler: a.revokeIssuerMoveLeftovers, pathParams: idPath, reqSchema: "IssuerMoveRevokeRequest", resSchema: "IssuerMoveRevokeResult", successCode: "200", mutation: true, perm: authz.IdentitiesWrite, alsoRequires: requiredTenantPermissions(authz.CertsRevoke)},
	}
}

func (a *API) listIssuerMoveSitesGuarded(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := requireTenantReads(r.Context(), tenantID, authz.DiscoveryRead, authz.ConnectorsRead); err != nil {
		a.writeError(w, err)
		return
	}
	a.listIssuerMoveSites(w, r, tenantID)
}

func issuerMoveSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	integer := func() *Schema { return &Schema{Type: "integer"} }
	boolean := func() *Schema { return &Schema{Type: "boolean"} }
	list := func(item *Schema) *Schema { return &Schema{Type: "array", Items: item} }
	object := func(props map[string]*Schema, required ...string) *Schema {
		return &Schema{Type: "object", Properties: props, Required: required}
	}
	siteProps := func() map[string]*Schema {
		return map[string]*Schema{"key": str(), "kind": {Type: "string", Enum: []string{issuerSiteManaged, issuerSiteFound, issuerSiteCannotMove}},
			"name": str(), "certificate_id": str(), "fingerprint": str(), "owner_id": str(), "identity_id": str(), "target_id": str(),
			"target_name": str(), "connector": str(), "agent_id": str(), "agent_name": str(), "cert_path": str(), "key_path": str(),
			"address": str(), "current_key": str(), "reason": str(),
			"proof": {Type: "string", Enum: []string{issuerProofHost, issuerProofPerson},
				Description: "For a site that a file scan found: host when the host proves that it holds the key before it gets a certificate, person when somebody has to confirm the site."},
			"proof_note": str()}
	}
	siteRequired := []string{"key", "kind", "name", "certificate_id", "fingerprint"}
	planProps := siteProps()
	planProps["movable"], planProps["needs"], planProps["new_key"] = boolean(), list(str()), str()
	planProps["key_type_changes"], planProps["preview"] = boolean(), ref("EndpointBindingPreview")
	choice := object(map[string]*Schema{"key": str(), "skip": boolean(),
		"confirmed": {Type: "boolean", Description: "A person knows that this host serves the site. A found site whose proof is person is moved only with it, because the scan is the word of that host's own agent."},
		"owner_id":  str(), "connector": str(), "host_profile": str(),
		"cert_path": str(), "key_path": str(), "verify_address": str(),
		"verify_server_name":                 {Type: "string", Description: "The host name to check the address with. A wildcard name needs one under it."},
		"wildcard_blast_radius_acknowledged": {Type: "boolean", Description: "Accept that the certificate of a found wildcard name works for every host directly under its domain."}}, "key")
	site := object(map[string]*Schema{"ordinal": integer(), "key": str(), "name": str(), "place": str(),
		"state": {Type: "string", Enum: []string{issuerStateCannotMove, issuerStateNotStarted, issuerStateWaitingApproval, issuerStateIssuing,
			issuerStateInstalled, issuerStateServed, issuerStateFailed, issuerStateRollingBack, issuerStateRolledBack}},
		"detail": str(), "current_key": str(), "new_key": str(), "identity_id": str(), "target_id": str(), "approval_request_id": str(),
		"can_retry": boolean(), "can_rollback": boolean(), "rollback_refused": str(),
		"unused_certificate": object(map[string]*Schema{"identity_id": str(), "serial": str(), "issuer": str(),
			"not_after": {Type: "string", Format: "date-time"}}, "identity_id", "serial", "issuer")},
		"ordinal", "key", "name", "place", "state", "can_retry", "can_rollback")
	move := object(map[string]*Schema{"id": str(), "authority": str(), "issuer_name": str(), "created_by": str(),
		"created_at": {Type: "string", Format: "date-time"}, "can_continue": boolean(), "sites": list(site), "way_back": str()},
		"id", "authority", "issuer_name", "created_by", "created_at", "can_continue", "sites", "way_back")
	return map[string]*Schema{
		"IssuerSiteList": object(map[string]*Schema{"authority": str(), "issuer_name": str(), "items": list(object(siteProps(), siteRequired...)),
			"total": integer(), "truncated": boolean(), "next_cursor": str()}, "authority", "issuer_name", "items", "total"),
		"IssuerMoveRequest": object(map[string]*Schema{"distrust_entry": str(), "issuer": str(), "authority_id": str(),
			"to_issuer": ref("EndpointIssuer"), "profile_name": str(), "owner_id": str(), "subject_key_algorithm": str(),
			"connector": str(), "host_profile": str(), "reason": str(), "sites": {Type: "array", Items: choice, Description: "Name up to 100 sites, from any page of the list, to move only those. Without it the sites of the first page move."},
			"preview_digest": str()}, "to_issuer"),
		"IssuerMovePreview": object(map[string]*Schema{"authority": str(), "issuer_name": str(), "digest": str(),
			"items":   list(object(planProps, append(siteRequired, "movable")...)),
			"movable": integer(), "blocked": integer(), "total": integer(), "truncated": boolean(),
			"selected": {Type: "integer", Description: "How many of the total sites the request takes: those it names, or those of the first page."}},
			"authority", "issuer_name", "digest", "items", "movable", "blocked", "total", "selected"),
		"IssuerMove": move,
		"IssuerMoveList": object(map[string]*Schema{"items": list(object(map[string]*Schema{"id": str(), "authority": str(),
			"issuer_name": str(), "created_by": str(), "created_at": {Type: "string", Format: "date-time"}, "sites": integer(),
			"requested": integer(), "awaiting_approval": integer(), "failed": integer(), "not_started": integer(), "cannot_move": integer()},
			"id", "authority", "issuer_name", "created_by", "created_at", "sites", "requested", "awaiting_approval", "failed",
			"not_started", "cannot_move"))}, "items"),
		"IssuerMoveActionRequest": object(map[string]*Schema{"sites": list(integer()), "reason": str()}),
	}
}

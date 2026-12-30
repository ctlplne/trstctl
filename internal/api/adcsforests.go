// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

const ADCSForestsUnavailable = "The multi-forest migration service is unavailable."

// ADCSForestsService answers the routes of the feature. op is the route's operation ID.
type ADCSForestsService interface {
	ServeADCSForests(a *API, op string, w http.ResponseWriter, r *http.Request)
}

// WithADCSForests attaches the Core service.
func WithADCSForests(svc ADCSForestsService) Option {
	return func(c *config) { c.adcsForests = svc }
}

// MutateADCSForest records a forest change once. The original and replayed
// responses must respect today's permissions, including receipts produced
// before the service started filtering cached relay IDs.
func (a *API) MutateADCSForest(w http.ResponseWriter, r *http.Request, idempotencyKey string, fn func(context.Context, string) (int, any, error)) {
	present := func(_ context.Context, tenantID string, body []byte, _ bool) ([]byte, error) {
		if a.Permits(r, tenantID, authz.AgentsRead) {
			return body, nil
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			return nil, err
		}
		delete(fields, "relay_id")
		return json.Marshal(fields)
	}
	a.mutateWithReferenceView(w, r, idempotencyKey, "", fn, true, present)
}

// A forest ledger can name a certificate and its requester before any
// inventory or move exists. Check the whole response type before dispatch,
// including commands that might change state or replay a stored response.
func (a *API) adcsForestRoute(rt route) route {
	var details bool
	switch rt.resSchema {
	case "ADCSForest", "ADCSForestList":
		rt.alsoRequires = []conditionalPermission{{Permission: authz.AgentsRead, When: "to include the relay ID"}}
	case "ADCSProgram", "ADCSProgramPreview", "ADCSWaveResult", "ADCSRetirement", "ADCSEvidencePackage":
		details = true
		rt.alsoRequires = requiredTenantPermissions(authz.CertsRead)
	}
	op := rt.opID
	rt.handler = func(w http.ResponseWriter, r *http.Request) {
		if a.adcsForests == nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, ADCSForestsUnavailable))
			return
		}
		if details {
			p, ok := r.Context().Value(principalCtxKey).(authz.Principal)
			scope := authz.Scope{TenantID: p.TenantID}
			if !ok || p.TenantID == "" || !p.Can(authz.CertsRead, scope) {
				w.Header().Set("X-Trstctl-Audit-Status", a.denialAudit.record(r, p, authz.CertsRead))
				a.writeProblem(w, deniedRoutePermission(authz.CertsRead))
				return
			}
			if err := a.checkABAC(r.Context(), r, p, authz.CertsRead, scope); err != nil {
				a.writeError(w, err)
				return
			}
		}
		a.adcsForests.ServeADCSForests(a, op, w, r)
	}
	return rt
}

func (a *API) adcsForestsRoutes() []route {
	const base = "/api/v1/adcs-forests"
	id := []param{pathUUID("id")}
	group := []param{pathUUID("id"), pathUUID("group")}
	read := func(path, op, summary, res string, params []param, query ...param) route {
		return a.adcsForestRoute(route{method: "GET", path: base + path, opID: op, summary: summary,
			pathParams: params, query: query, resSchema: res, successCode: "200", perm: authz.DiscoveryRead})
	}
	change := func(method, path, op, summary, req, res, code string, params []param, perm authz.Permission) route {
		return a.adcsForestRoute(route{method: method, path: base + path, opID: op, summary: summary,
			pathParams: params, reqSchema: req, resSchema: res, successCode: code, mutation: true, perm: perm})
	}
	preview := read("/programs/{id}/preview", "previewADCSProgram", "Say what each group of a migration would move, what cannot move and why, and what waits", "ADCSProgramPreview", id)
	evidence := read("/programs/{id}/evidence", "getADCSProgramEvidence", "Get the signed evidence of a migration by forest, which verifies offline", "ADCSEvidencePackage", id)
	evidence.perm, evidence.sensitiveResponse = authz.AuditRead, true
	certificates := read("/forests/{id}/certificates", "listADCSForestCertificates",
		"List the unexpired certificates a forest's authorities issued, with template, requesting account and where each is installed", "ADCSForestCertificateList", id,
		param{name: "limit", typ: "integer", desc: "page size, 1-500 (default 100)"}, param{name: "cursor", typ: "string", desc: "the previous page's next_cursor"})
	certificates.perm = authz.CertsRead
	// Deciding what a group may move, and what may stay behind, counts toward
	// the second person that the plan needs.
	approval := func(r route) route {
		r.approval = true
		r.alsoRequires = requiredTenantPermissions(authz.CertsRead, authz.CertsIssue)
		return r
	}
	return []route{
		read("/forests", "listADCSForests", "List the Active Directory forests: whether each is known now, or unknown since when", "ADCSForestList", nil),
		change("POST", "/forests", "addADCSForest", "Add a forest from its AD CS discovery source and the authorities to read", "ADCSForestRequest", "ADCSForest", "201", nil, authz.DiscoveryWrite),
		read("/forests/{id}", "getADCSForest", "One forest: authorities, templates, trusts and what was last read", "ADCSForest", id),
		change("DELETE", "/forests/{id}", "removeADCSForest", "Stop reading a forest and forget what was read; the directory is not touched", "", "ADCSForest", "200", id, authz.DiscoveryWrite),
		change("POST", "/forests/{id}/schedule", "setADCSForestSchedule", "Start or stop recurring reads through this forest's relay", "ADCSForestScheduleRequest", "ADCSForest", "200", id, authz.DiscoveryWrite),
		change("POST", "/forests/{id}/read", "readADCSForest", "Ask the forest's relay to read its trusts and issued certificates now", "", "ADCSForest", "202", id, authz.DiscoveryWrite),
		certificates,
		read("/forests/{id}/dependencies", "getADCSForestDependencies", "Say what depends on each authority of a forest, and what would break if it ended today", "ADCSDependencies", id),
		read("/programs", "listADCSPrograms", "List migration programs across forests", "ADCSProgramList", nil),
		change("POST", "/programs", "saveADCSProgram", "Create a migration program, or replace its plan of waves and groups", "ADCSProgramRequest", "ADCSProgram", "201", nil, authz.DiscoveryWrite),
		read("/programs/{id}", "getADCSProgram", "One program: its waves, each group's approval, move and state", "ADCSProgram", id),
		change("DELETE", "/programs/{id}", "removeADCSProgram", "Remove a program; moves that were started stay and can be taken back on their own page", "", "ADCSProgram", "200", id, authz.DiscoveryWrite),
		preview,
		approval(change("POST", "/programs/{id}/groups/{group}/decision", "decideADCSGroup", "Approve or refuse a group as its named approver", "ADCSGroupDecisionRequest", "ADCSProgram", "200", group, authz.ApprovalsReview)),
		change("POST", "/programs/{id}/waves/{wave}/start", "startADCSWave", "Start every approved group of a wave inside its time window; groups of an unknown forest do not start", "", "ADCSWaveResult", "200",
			[]param{pathUUID("id"), {name: "wave", typ: "integer", desc: "wave number", required: true}}, authz.CertsIssue),
		change("POST", "/programs/{id}/groups/{group}/continue", "continueADCSGroup", "Retry failed sites and carry approved ones on", "", "ADCSProgram", "200", group, authz.CertsIssue),
		change("POST", "/programs/{id}/groups/{group}/rollback", "rollbackADCSGroup", "Put the certificates of one group back", "ADCSRollbackRequest", "ADCSProgram", "200", group, authz.CertsIssue),
		read("/programs/{id}/retirement", "getADCSRetirement", "Say for each old authority what still depends on it and what to do before it can be retired", "ADCSRetirement", id),
		approval(change("POST", "/programs/{id}/exceptions", "acceptADCSException", "Accept, with a reason, a certificate that will be left at the old authority", "ADCSExceptionRequest", "ADCSRetirement", "200", id, authz.ApprovalsReview)),
		change("POST", "/programs/{id}/retirement", "retireADCSAuthority", "Record that an old authority meets every criterion and is retired", "ADCSRetireRequest", "ADCSRetirement", "200", id, authz.CertsIssue),
		evidence,
	}
}

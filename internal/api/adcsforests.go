// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

// Migrating certificates across several Active Directory forests is an
// Enterprise feature. Core keeps the routes, their contract and the refusal; the
// work is attached from outside and stays nil without a license. Discovery,
// template modernization and migration inside one forest are free and need
// nothing here.

// ADCSForestsUnlicensed is what every way into the feature answers when no
// license attached it.
const ADCSForestsUnlicensed = "Migration across several Active Directory forests needs an Enterprise license. Discovery, template modernization and migration inside one forest stay free."

// ADCSForestsService answers the routes of the feature. op is the route's operation ID.
type ADCSForestsService interface {
	ServeADCSForests(a *API, op string, w http.ResponseWriter, r *http.Request)
}

// WithADCSForests attaches the licensed service.
func WithADCSForests(svc ADCSForestsService) Option {
	return func(c *config) { c.adcsForests = svc }
}

func (a *API) adcsForestsHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.adcsForests == nil {
			a.writeProblem(w, problem.New(http.StatusForbidden, ADCSForestsUnlicensed))
			return
		}
		a.adcsForests.ServeADCSForests(a, op, w, r)
	}
}

func (a *API) adcsForestsRoutes() []route {
	const base = "/api/v1/adcs-forests"
	id := []param{pathUUID("id")}
	group := []param{pathUUID("id"), pathUUID("group")}
	read := func(path, op, summary, res string, params []param, query ...param) route {
		return route{method: "GET", path: base + path, opID: op, summary: summary, handler: a.adcsForestsHandler(op),
			pathParams: params, query: query, resSchema: res, successCode: "200", perm: authz.DiscoveryRead}
	}
	change := func(method, path, op, summary, req, res, code string, params []param, perm authz.Permission) route {
		return route{method: method, path: base + path, opID: op, summary: summary, handler: a.adcsForestsHandler(op),
			pathParams: params, reqSchema: req, resSchema: res, successCode: code, mutation: true, perm: perm}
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
		return r
	}
	return []route{
		read("/forests", "listADCSForests", "List the Active Directory forests: whether each is known now, or unknown since when", "ADCSForestList", nil),
		change("POST", "/forests", "addADCSForest", "Add a forest from its AD CS discovery source and the authorities to read", "ADCSForestRequest", "ADCSForest", "201", nil, authz.DiscoveryWrite),
		read("/forests/{id}", "getADCSForest", "One forest: authorities, templates, trusts and what was last read", "ADCSForest", id),
		change("DELETE", "/forests/{id}", "removeADCSForest", "Stop reading a forest and forget what was read; the directory is not touched", "", "ADCSForest", "200", id, authz.DiscoveryWrite),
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

// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

// One picture of the cryptography of several installations is an Enterprise
// feature. Core keeps the routes, their contract and the refusal; the work is
// attached from outside and stays nil without a license. The CBOM of one
// installation is free and needs nothing here.

// EstateUnlicensed is what every way into the feature answers when no license
// attached it.
const EstateUnlicensed = "One CBOM across several installations needs an Enterprise license. The CBOM of this installation stays free."

// EstateService answers the routes of the feature. op is the route's operation ID.
type EstateService interface {
	ServeEstate(a *API, op string, w http.ResponseWriter, r *http.Request)
}

// WithEstate attaches the licensed service.
func WithEstate(svc EstateService) Option {
	return func(c *config) { c.estate = svc }
}

func (a *API) estateHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.estate == nil {
			a.writeProblem(w, problem.New(http.StatusForbidden, EstateUnlicensed))
			return
		}
		a.estate.ServeEstate(a, op, w, r)
	}
}

func (a *API) estateRoutes() []route {
	id := []param{pathUUID("id")}
	const base = "/api/v1/estate"
	read := func(path, op, summary, res string, query ...param) route {
		return route{method: "GET", path: base + path, opID: op, summary: summary, handler: a.estateHandler(op), query: query, resSchema: res, successCode: "200", perm: authz.EstateRead}
	}
	change := func(method, path, op, summary, req, res, code string, params []param) route {
		return route{method: method, path: base + path, opID: op, summary: summary, handler: a.estateHandler(op), pathParams: params, reqSchema: req, resSchema: res, successCode: code, mutation: true, perm: authz.EstateManage}
	}
	riskOnly := param{name: "risk", typ: "boolean", desc: "only what is at risk: weak, out of policy, or expiring within 30 days"}
	shares := read("/shares", "listEstateShares", "List what this installation agreed to share, with whom and until when", "EstateShareList")
	shares.perm = authz.EstateManage
	viewers := read("/viewers", "listEstateViewers", "List who may see which business units", "EstateViewerList")
	viewers.perm = authz.EstateManage
	export := read("/shares/{id}/export", "exportEstateShare", "Get the signed export of one agreement, to send to its center or to carry there", "EstateBundle")
	export.pathParams, export.perm, export.sensitiveResponse = id, authz.EstateExport, true
	preview := route{method: "POST", path: base + "/installations/preview", opID: "previewEstateCard",
		summary: "Show the key fingerprint of an installation's card, to compare before registering it", handler: a.estateHandler("previewEstateCard"),
		readOnly: true, reqSchema: "EstateCardPreviewRequest", resSchema: "EstateCardPreview", successCode: "200", perm: authz.EstateManage}
	return []route{
		shares,
		change("POST", "/shares", "createEstateShare", "Allow a center to receive named parts of this installation's CBOM until a date", "EstateShareRequest", "EstateShare", "201", nil),
		change("DELETE", "/shares/{id}", "endEstateShare", "Stop sharing with a center, at once", "", "EstateShare", "200", id),
		export,
		func() route {
			fetches := read("/shares/{id}/fetches", "listEstateShareFetches", "List what was taken with one agreement: when, by which reader, how much and its digest", "EstateFetchList")
			fetches.pathParams, fetches.perm = id, authz.EstateManage
			return fetches
		}(),
		change("POST", "/shares/{id}/confirm", "confirmEstateShare", "Stand behind an agreement whose person can no longer agree to it", "", "EstateShare", "200", id),
		preview,
		read("/installations", "listEstateInstallations", "List the installations of the estate: last data, its age, what is missing and why", "EstateInstallationList"),
		change("POST", "/installations", "registerEstateInstallation", "Register an installation from the card it made, to collect over the network or by file", "EstateInstallationRequest", "EstateInstallation", "201", nil),
		change("DELETE", "/installations/{id}", "removeEstateInstallation", "Remove an installation and what it sent", "", "EstateInstallation", "200", id),
		change("POST", "/installations/{id}/import", "importEstateBundle", "Take a carried export of a registered installation and read it in the background", "EstateBundle", "EstateImport", "202", id),
		change("POST", "/installations/{id}/collect", "collectEstateInstallation", "Collect from an installation now", "", "EstateInstallation", "202", id),
		read("/picture", "getEstatePicture", "Counts of the estate by algorithm, issuer, owner, application, business unit or migration readiness", "EstatePicture",
			param{name: "view", typ: "string", desc: "algorithm (default), issuer, owner, application, business_unit or readiness"}, riskOnly),
		read("/items", "listEstateItems", "List the certificates, keys and uses of cryptography, with every place each was seen, what must move first at the top", "EstateItemList",
			param{name: "limit", typ: "integer", desc: "page size, 1-200 (default 50)"}, param{name: "cursor", typ: "string", desc: "the previous page's next_cursor"},
			param{name: "view", typ: "string", desc: "with value: algorithm, issuer, owner, application, business_unit or readiness"},
			param{name: "value", typ: "string", desc: "only the items of this group"}, riskOnly),
		read("/conflicts", "listEstateConflicts", "List facts on which installations disagree, and what was decided", "EstateConflictList",
			param{name: "limit", typ: "integer", desc: "page size, 1-200 (default 50)"}, param{name: "cursor", typ: "string", desc: "the previous page's next_cursor"}),
		change("POST", "/conflicts/decide", "decideEstateConflict", "Decide a disagreement, with a reason; no installation's own data changes", "EstateDecisionRequest", "EstateConflict", "200", nil),
		read("/progress", "getEstateProgress", "The counts of the estate over time", "EstateProgress"),
		read("/export", "exportEstate", "Export the estate as CycloneDX or as a table that names each fact's source", "EstateExport",
			param{name: "format", typ: "string", desc: "cyclonedx (default) or csv"}),
		read("/evidence", "getEstateEvidence", "Get a signed evidence package of what you may see, which verifies offline", "EstateEvidencePackage"),
		change("PUT", "/viewers", "setEstateViewer", "Give a reader the business units they may see, or take them all away", "EstateViewerRequest", "EstateViewer", "200", nil),
		viewers,
	}
}

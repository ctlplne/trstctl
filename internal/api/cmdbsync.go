// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

// Keeping ServiceNow's configuration database up to date after every lifecycle
// change is an Enterprise feature. Core keeps the routes, their contract and the
// refusal; the work is attached from outside and stays nil without a license.
// The certificate export and the reading of owners are free and need nothing here.

// CMDBSyncUnlicensed is what every way into the feature answers when no license
// attached it.
const CMDBSyncUnlicensed = "Keeping ServiceNow's configuration database up to date needs an Enterprise license. Exporting a certificate to ServiceNow yourself stays free."

// CMDBSyncService answers the routes of the feature. op is the route's operation ID.
type CMDBSyncService interface {
	ServeCMDBSync(a *API, op string, w http.ResponseWriter, r *http.Request)
}

// WithCMDBSync attaches the licensed service.
func WithCMDBSync(svc CMDBSyncService) Option {
	return func(c *config) { c.cmdbSync = svc }
}

// LicensedChange is a change that a licensed route makes and that a second
// person decides where the installation asks for two.
type LicensedChange struct {
	// Change names the act; ResourceKind and Action are its entry in the approval queue.
	Change, ResourceKind, Action string
	ResourceID, Name             string
	// From is the state the change starts from, so that a later change of the same
	// kind is its own request.
	From, Reason string
	// Statement says what changes, one sentence each.
	Statement []string
}

// GovernChange records a change with its reason and, where a second person
// decides, first asks for that decision. A nil error says to go on.
func (a *API) GovernChange(ctx context.Context, tenantID, requester, command string, c LicensedChange) error {
	return a.decideGovernanceChange(ctx, tenantID, requester, command, governedChange{
		Change: c.Change, ResourceKind: c.ResourceKind, Action: c.Action, ResourceID: c.ResourceID,
		Name: c.Name, From: c.From, Reason: c.Reason, Statement: c.Statement,
	})
}

func (a *API) cmdbSyncHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.cmdbSync == nil {
			a.writeProblem(w, problem.New(http.StatusForbidden, CMDBSyncUnlicensed))
			return
		}
		a.cmdbSync.ServeCMDBSync(a, op, w, r)
	}
}

func (a *API) cmdbSyncRoutes() []route {
	const base = "/api/v1/cmdb-sync/instances"
	id := []param{pathUUID("id")}
	read := func(path, op, summary, res string, params []param, query ...param) route {
		return route{method: "GET", path: base + path, opID: op, summary: summary, handler: a.cmdbSyncHandler(op),
			pathParams: params, query: query, resSchema: res, successCode: "200", perm: authz.ConnectorsRead}
	}
	change := func(method, path, op, summary, req, res, code string, params []param) route {
		return route{method: method, path: base + path, opID: op, summary: summary, handler: a.cmdbSyncHandler(op),
			pathParams: params, reqSchema: req, resSchema: res, successCode: code, mutation: true, perm: authz.ConnectorsWrite}
	}
	return []route{
		read("", "listCMDBSyncInstances", "List the ServiceNow instances that trstctl keeps up to date, and how the writing goes", "CMDBSyncInstanceList", nil),
		change("POST", "", "createCMDBSyncInstance", "Configure a ServiceNow instance with its own write credential; it writes nothing until switched on", "CMDBSyncInstanceRequest", "CMDBSyncInstance", "201", nil),
		read("/{id}", "getCMDBSyncInstance", "One instance: state, last success, what waits and why it pauses", "CMDBSyncInstance", id),
		change("PUT", "/{id}", "updateCMDBSyncInstance", "Change an instance that is not switched on", "CMDBSyncInstanceRequest", "CMDBSyncInstance", "200", id),
		change("DELETE", "/{id}", "removeCMDBSyncInstance", "Forget an instance that is off; its records stay in ServiceNow", "", "CMDBSyncInstance", "200", id),
		change("PUT", "/{id}/credential", "setCMDBSyncCredential", "Replace the write credential and let a paused instance try again", "CMDBSyncCredentialRequest", "CMDBSyncInstance", "200", id),
		change("POST", "/{id}/preview", "previewCMDBSyncInstance", "Read ServiceNow and say what the next run would write", "", "CMDBSyncPreview", "200", id),
		change("POST", "/{id}/enable", "enableCMDBSyncInstance", "Switch the writing on; a second person decides where the installation asks for two", "CMDBSyncEnableRequest", "CMDBSyncInstance", "200", id),
		change("POST", "/{id}/disable", "disableCMDBSyncInstance", "Stop the writing and say what stays in ServiceNow", "", "CMDBSyncStopped", "200", id),
		change("POST", "/{id}/sync", "syncCMDBSyncInstance", "End a pause, try failed records again and look for edits in ServiceNow", "", "CMDBSyncInstance", "202", id),
		read("/{id}/items", "listCMDBSyncItems", "List the configuration items: written values, conflicts, doubles and refusals", "CMDBSyncItemList", id,
			param{name: "status", typ: "string", desc: "synced, conflict, duplicate, failed or missing"},
			param{name: "limit", typ: "integer", desc: "page size, 1-500 (default 50)"}, param{name: "cursor", typ: "string", desc: "the previous page's next_cursor"}),
		change("POST", "/{id}/items/{item}/decide", "decideCMDBSyncItem", "Keep ServiceNow's value, overwrite it, or make a deleted record again", "CMDBSyncDecisionRequest", "CMDBSyncItem", "200",
			[]param{pathUUID("id"), pathUUID("item")}),
	}
}

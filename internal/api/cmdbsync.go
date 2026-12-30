// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

const CMDBSyncUnavailable = "The ServiceNow reconciliation service is unavailable."

// CMDBSyncService answers the routes of the feature. op is the route's operation ID.
type CMDBSyncService interface {
	ServeCMDBSync(a *API, op string, w http.ResponseWriter, r *http.Request)
}

// WithCMDBSync attaches the Core service.
func WithCMDBSync(svc CMDBSyncService) Option {
	return func(c *config) { c.cmdbSync = svc }
}

// LicensedChange describes one operation and what its reviewer sees.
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

// GovernChange binds the decision to the exact operation, requester and statement.
// Continuous writes to ServiceNow always require an independent reviewer.
func (a *API) GovernChange(ctx context.Context, tenantID, requester, command string, c LicensedChange) error {
	change := governedChange{
		Change: c.Change, ResourceKind: c.ResourceKind, Action: c.Action, ResourceID: c.ResourceID,
		Name: c.Name, From: c.From, Reason: c.Reason, Statement: c.Statement,
	}
	if c.Change == "cmdb_sync.enable" {
		if a.store == nil || a.orch == nil || a.log == nil || a.approvals == nil {
			return errStatus(http.StatusServiceUnavailable, "ServiceNow writes require an approval service.")
		}
		// An installation can let one person decide other changes. Someone else
		// must approve the destination and fields of a continuous export.
		reviewers, err := a.store.WhoCanDecide(ctx, tenantID, requester, authz.ApprovalKindOf(c.ResourceKind, c.Action),
			store.ApprovalSubject{ResourceKind: c.ResourceKind, ResourceID: c.ResourceID, ResourceName: c.Name}, 1)
		if err != nil {
			return err
		}
		if len(reviewers) == 0 {
			return errStatus(http.StatusForbidden, "A different reviewer must approve ServiceNow writes. Give another member permission to approve access changes.")
		}
		change.ByRule = true
		change.Approvals = a.requiredApprovals()
	}
	return a.decideGovernanceChange(ctx, tenantID, requester, command, change)
}

func (a *API) cmdbSyncHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.cmdbSync == nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, CMDBSyncUnavailable))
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
	// A preview, item list or decision includes certificate data. Advertise
	// the same tenant permission that the service checks before reading it.
	records := func(rt route) route {
		rt.alsoRequires = requiredTenantPermissions(authz.CertsRead)
		return rt
	}
	return []route{
		read("", "listCMDBSyncInstances", "List the ServiceNow instances that trstctl keeps up to date, and how the writing goes", "CMDBSyncInstanceList", nil),
		change("POST", "", "createCMDBSyncInstance", "Configure a ServiceNow instance with its own write credential; it writes nothing until switched on", "CMDBSyncInstanceRequest", "CMDBSyncInstance", "201", nil),
		read("/{id}", "getCMDBSyncInstance", "One instance: state, last success, what waits and why it pauses", "CMDBSyncInstance", id),
		change("PUT", "/{id}", "updateCMDBSyncInstance", "Change an instance that is not switched on", "CMDBSyncInstanceRequest", "CMDBSyncInstance", "200", id),
		change("DELETE", "/{id}", "removeCMDBSyncInstance", "Forget an instance that is off; its records stay in ServiceNow", "", "CMDBSyncInstance", "200", id),
		change("PUT", "/{id}/credential", "setCMDBSyncCredential", "Replace the write credential and let a paused instance try again", "CMDBSyncCredentialRequest", "CMDBSyncInstance", "200", id),
		records(change("POST", "/{id}/preview", "previewCMDBSyncInstance", "Read ServiceNow and say what the next run would write", "", "CMDBSyncPreview", "200", id)),
		change("POST", "/{id}/enable", "enableCMDBSyncInstance", "Enable ServiceNow writes after an independent reviewer approves the preview", "CMDBSyncEnableRequest", "CMDBSyncInstance", "200", id),
		change("POST", "/{id}/disable", "disableCMDBSyncInstance", "Stop the writing and say what stays in ServiceNow", "", "CMDBSyncStopped", "200", id),
		change("POST", "/{id}/sync", "syncCMDBSyncInstance", "End a pause, try failed records again and look for edits in ServiceNow", "", "CMDBSyncInstance", "202", id),
		records(read("/{id}/items", "listCMDBSyncItems", "List the configuration items: written values, conflicts, doubles and refusals", "CMDBSyncItemList", id,
			param{name: "status", typ: "string", desc: "synced, conflict, duplicate, failed or missing"},
			param{name: "limit", typ: "integer", desc: "page size, 1-500 (default 50)"}, param{name: "cursor", typ: "string", desc: "the previous page's next_cursor"})),
		records(change("POST", "/{id}/items/{item}/decide", "decideCMDBSyncItem", "Keep ServiceNow's value, overwrite it, or make a deleted record again", "CMDBSyncDecisionRequest", "CMDBSyncItem", "200",
			[]param{pathUUID("id"), pathUUID("item")})),
	}
}

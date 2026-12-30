// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

type cmdbCatalogService struct{}

func (cmdbCatalogService) ServeCMDBSync(*API, string, http.ResponseWriter, *http.Request) {
	panic("listing permissions should never contact ServiceNow")
}

func TestCertificatePermissionsInIntegrationCatalogs(t *testing.T) {
	a := mcpTestAPI(WithADCSForests(&forestDispatch{}), WithCMDBSync(cmdbCatalogService{}))
	routes := a.routes()
	check := func(p authz.Principal, want map[string]bool) {
		t.Helper()
		srv := a.mcpServerFor(p, routes)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/mcp/tools", nil)
		req = req.WithContext(context.WithValue(req.Context(), principalCtxKey, p))
		visible, _, err := a.mcpVisibleTools(req, p, srv, routes)
		if err != nil {
			t.Fatal(err)
		}
		listed := make(map[string]bool)
		for _, name := range visible {
			if tool, ok := srv.RESTTool(name); ok {
				listed[tool.OperationID] = true
			}
		}
		for op, allowed := range want {
			rt := routeOf(t, a, op)
			if got := capabilityOperationAccess(p, rt); (got == "allowed") != allowed || got == "scoped" {
				t.Errorf("%s: capability %q, want allowed=%v", op, got, allowed)
			}
			humanDecision := op == "decideADCSGroup" || op == "acceptADCSException"
			if listed[op] != (allowed && !humanDecision) {
				t.Errorf("%s: listed=%v, allowed=%v, exclusion=%q", op, listed[op], allowed, mcpExclusion(rt))
			}
			if rt.mutation {
				w := httptest.NewRecorder()
				if ok := a.holdsHandlerPermissions(w, req, p, rt, mcpChangeInput{path: req.PathValue}); ok != allowed || !allowed && w.Code != http.StatusForbidden {
					t.Errorf("%s: preflight %t (%d), want %v", op, ok, w.Code, allowed)
				}
			}
		}
	}
	for _, read := range []bool{false, true} {
		p := principalHolding(authz.ConnectorsRead, authz.ConnectorsWrite)
		if read {
			p = principalHolding(authz.ConnectorsRead, authz.ConnectorsWrite, authz.CertsRead)
		}
		check(p, map[string]bool{"listCMDBSyncInstances": true, "disableCMDBSyncInstance": true,
			"previewCMDBSyncInstance": read, "listCMDBSyncItems": read, "decideCMDBSyncItem": read})
	}
	// A reviewer in a different domain can enter the approval queue.
	// That alone never authorizes certificate migration decisions.
	for _, p := range []authz.Principal{principalHolding(authz.AccessWrite, authz.CertsRead), principalHolding(authz.CertsIssue),
		principalHolding(authz.CertsIssue, authz.CertsRead)} {
		scope := authz.Scope{TenantID: p.TenantID}
		if !p.Can(authz.ApprovalsReview, scope) {
			t.Fatal("test requires an existing reviewer")
		}
		allowed := p.Can(authz.CertsIssue, scope) && p.Can(authz.CertsRead, scope)
		check(p, map[string]bool{"decideADCSGroup": allowed, "acceptADCSException": allowed})
	}
}

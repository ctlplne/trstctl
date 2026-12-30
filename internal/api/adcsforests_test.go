// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/policy"
)

// A partial API without the service must report an unavailable dependency.
func TestADCSForestRoutesReportMissingService(t *testing.T) {
	a := &API{}
	routes := a.adcsForestsRoutes()
	if len(routes) != 21 {
		t.Fatalf("routes = %d", len(routes))
	}
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		rt.handler(rec, httptest.NewRequest(rt.method, rt.path, nil))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), ADCSForestsUnavailable) {
			t.Errorf("%s: %d %s", rt.opID, rec.Code, rec.Body.String())
		}
		if ready, why := a.runtimeRouteAvailability(rt, ""); ready || why != ADCSForestsUnavailable {
			t.Errorf("%s: available = %v, %q", rt.opID, ready, why)
		}
	}
}

type forestDispatch struct{ calls int }

func (s *forestDispatch) ServeADCSForests(_ *API, _ string, w http.ResponseWriter, _ *http.Request) {
	s.calls++
	w.WriteHeader(http.StatusNoContent)
}

type denyForestRead struct{ deny bool }

func (d *denyForestRead) EvaluateDeny(_ context.Context, in policy.ABACInput) (policy.ABACDecision, error) {
	return policy.ABACDecision{Deny: d.deny && in.Permission == string(authz.CertsRead)}, nil
}

// Both certificate identities and installation details can occur in an
// answer. The check must precede service dispatch, including on commands
// which return the updated view or replay an earlier idempotent answer.
func TestADCSForestRouteCertificateAccess(t *testing.T) {
	service := &forestDispatch{}
	rules := &denyForestRead{}
	var caller authz.Principal
	a := New(nil, nil, nil, WithADCSForests(service), WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return caller, nil }), WithABACDenyOverlay(rules, nil, nil))
	for _, rt := range a.adcsForestsRoutes() {
		t.Run(rt.opID, func(t *testing.T) {
			var needsRead bool
			switch rt.opID {
			case "getADCSProgram", "saveADCSProgram", "removeADCSProgram", "previewADCSProgram", "decideADCSGroup", "startADCSWave", "continueADCSGroup", "rollbackADCSGroup",
				"getADCSRetirement", "acceptADCSException", "retireADCSAuthority", "getADCSProgramEvidence":
				needsRead = true
			}
			listed := false
			for _, p := range rt.alsoRequires {
				if p.Permission == authz.CertsRead && p.tenantRequired {
					listed = true
				}
			}
			if listed != needsRead {
				t.Errorf("catalog requires tenant certs:read = %v, want %v", listed, needsRead)
			}
			primary := rt.perm
			if primary == authz.ApprovalsReview {
				primary = authz.CertsIssue
			}
			check := func(want int, deny bool, permissions ...authz.Permission) {
				t.Helper()
				rules.deny = deny
				caller = principalHolding(permissions...)
				service.calls = 0
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(rt.method, rt.path, nil)
				a.guard(rt.perm, rt.scope, rt.handler)(rec, req)
				if rec.Code != want || want == http.StatusNoContent && service.calls != 1 || want == http.StatusForbidden && service.calls != 0 {
					t.Errorf("grants=%v policy deny=%t: status %d, service calls %d, want %d", permissions, deny, rec.Code, service.calls, want)
				}
			}
			if needsRead {
				check(http.StatusForbidden, false, primary)
				check(http.StatusForbidden, false, authz.CertsRead)
				check(http.StatusForbidden, true, primary, authz.CertsRead)
				check(http.StatusNoContent, false, primary, authz.CertsRead)
			} else {
				check(http.StatusNoContent, false, primary)
			}
		})
	}
}

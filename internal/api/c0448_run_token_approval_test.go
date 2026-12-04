// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

// TestC0448RunTokensCannotVoteOnApprovals proves a bound access-bundle run
// token is refused on approval routes even when it is not marked delegated.
func TestC0448RunTokensCannotVoteOnApprovals(t *testing.T) {
	a := New(nil, nil, nil)
	a.denialAudit.appendDecision = func(context.Context, string, orchestrator.AuthzDecision) error { return nil }
	reached := false
	h := a.refuseDelegatedApproval(authz.ApprovalsReview, func(http.ResponseWriter, *http.Request) { reached = true })
	for name, principal := range map[string]authz.Principal{
		"run token": {TenantID: "11111111-1111-1111-1111-111111111111", Subject: "alice", RunID: "run-1"},
		"delegated": {TenantID: "11111111-1111-1111-1111-111111111111", Subject: "alice", Delegated: true},
	} {
		reached = false
		req := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/x/approve", nil)
		req = req.WithContext(context.WithValue(req.Context(), principalCtxKey, principal))
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusForbidden || reached {
			t.Fatalf("%s: status %d reached=%v, want 403 before the handler", name, rec.Code, reached)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/x/approve", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalCtxKey, authz.Principal{TenantID: "t", Subject: "alice"}))
	h(httptest.NewRecorder(), req)
	if !reached {
		t.Fatal("an ordinary principal was refused")
	}
}

// TestC0448ReservedSystemSubjectPrefixIsNotAGrantPrincipal proves a grant
// principal cannot carry the control plane's system-actor prefix.
func TestC0448ReservedSystemSubjectPrefixIsNotAGrantPrincipal(t *testing.T) {
	if _, err := validAccessPrincipal("trstctl:custody-signer"); err == nil {
		t.Fatal("a trstctl: principal was accepted")
	}
	if got, err := validAccessPrincipal("alice@example.test"); err != nil || got != "alice@example.test" {
		t.Fatalf("ordinary principal = %q, %v", got, err)
	}
}

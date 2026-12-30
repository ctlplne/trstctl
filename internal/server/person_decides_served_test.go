// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A second person is a person. A key made on the server's host, a key with no record that
// its holder made it, and a key made with either of them decide nothing, whatever their
// scopes say; a key that a person made for themselves does.
func TestServedOnlyAPersonDecides(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := context.Background()
	scopes := []string{"access:read", "access:write", "access:approve", "certs:issue", "profiles:read", "profiles:write",
		"issuers:read", "issuers:write", "keys:approve"}
	requester := seedServedAPIToken(t, ctx, h.store, h.tenant, "requester@example.test", scopes)

	hostKey, _ := mintHostToken(t, h, "not-a-person-bot", scopes...)
	hostChild := createServedToken(t, h.ts, hostKey, "not-a-person-bot", scopes)
	// The key of a program that was never signed in: nothing says its holder made it.
	unknown := seedMakerlessToken(t, ctx, h.store, h.tenant, "batch-job", scopes)
	unknownChild := createServedToken(t, h.ts, unknown, "batch-job", scopes)
	personKey := seedServedAPIToken(t, ctx, h.store, h.tenant, "reviewer@example.test", scopes)
	ownKey := createServedToken(t, h.ts, personKey, "reviewer@example.test", scopes)

	queued, err := h.srv.orch.EnsureOperationApprovalRequest(ctx, h.tenant, orchestrator.OperationApprovalIntent{
		ResourceKind: "code_signing", ResourceID: "code-signing/release", Action: "sign",
		Requester: "requester@example.test", FromState: "requested", ToState: "signed",
		TargetVersion: 1, RequiredApprovals: 1, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	parkedProfile := parkGovernedProfile(t, h, requester, "person-governed")
	spec := map[string]any{"common_name": "person root", "max_path_len": 1,
		"ttl_seconds": int64((365 * 24 * time.Hour).Seconds()), "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h, requester, "create_root", "", spec, 1, "person-ceremony")
	const accessID = "77777777-7777-4777-8777-777777777778"
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/requests", requester, "person-access", map[string]any{
		"id": accessID, "requested_action": "grant", "nhi_id": "github-app:deployer", "nhi_kind": "oauth_app",
		"resource": "github:org/infra", "entitlement": "repo:write", "reason": "deploys", "risk": "high",
		"required_approvals": 1, "change_ref": "github:org/infra#1",
	}); status != http.StatusCreated {
		t.Fatalf("create access request = %d %s", status, body)
	}

	gates := []struct {
		name, path string
		body       map[string]any
		ok         int
	}{
		{"approval queue", "/api/v1/approval-requests/" + queued.ID + "/approvals",
			map[string]any{"intent_digest": queued.IntentDigest}, http.StatusOK},
		{"certificate rule", "/api/v1/profiles/approvals/" + parkedProfile + "/approvals",
			map[string]any{"reason": "reviewed"}, http.StatusOK},
		{"CA ceremony", "/api/v1/ca/ceremonies/" + ceremony.ID + "/approvals", map[string]any{}, http.StatusOK},
		{"access request", "/api/v1/access/requests/" + accessID + "/decisions",
			map[string]any{"decision": "approved", "reason": "reviewed"}, http.StatusOK},
	}
	refused := map[string]string{
		"host key": hostKey, "child of a host key": hostChild, "program key": unknown, "child of a program key": unknownChild,
	}
	for _, gate := range gates {
		for who, token := range refused {
			status, body := doBearer(t, h.ts, http.MethodPost, gate.path, token, "person-"+gate.name+who, gate.body)
			if status != http.StatusForbidden || !strings.Contains(string(body), "a decision comes from a person") ||
				!strings.Contains(string(body), "Sign in to the console") {
				t.Errorf("%s decided with a %s = %d %s, want 403 saying that a person decides and how", gate.name, who, status, body)
			}
		}
	}
	// A refusal of a request is a decision too.
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+queued.ID+"/denials", hostKey, "person-deny",
		map[string]any{"intent_digest": queued.IntentDigest, "reason": "no"}); status != http.StatusForbidden {
		t.Errorf("request refused with a host key = %d %s, want 403", status, body)
	}
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles/approvals/"+parkedProfile+"/denials", hostKey,
		"person-deny-rule", map[string]any{"reason": "no"}); status != http.StatusForbidden {
		t.Errorf("rule refused with a host key = %d %s, want 403", status, body)
	}
	// A paid feature without its license decides nothing for a person either: the answer
	// names the license, so that nobody signs in for nothing.
	everything, _ := mintHostToken(t, h, "license-bot", "*")
	// Consolidated inventory is Core; a missing service still cannot let a machine decide.
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/estate/conflicts/decide", everything, "person-core-unavailable",
		map[string]any{}); status != http.StatusForbidden || !strings.Contains(string(body), api.EstateUnavailable) ||
		!strings.Contains(string(body), "a decision comes from a person") || strings.Contains(string(body), "Enterprise license") {
		t.Errorf("unavailable Core decision = %d %s, want service and person refusal without a license requirement", status, body)
	}
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/campaign-rounds/"+queued.ID+"/decisions", everything, "person-unlicensed",
		map[string]any{}); status != http.StatusForbidden || !strings.Contains(string(body), api.AccessCampaignsUnlicensed) || !strings.Contains(string(body), "need an Enterprise license") {
		t.Errorf("a decision of an unlicensed feature = %d %s, want 403 naming the license", status, body)
	}
	got, err := h.store.GetOperationApproval(ctx, h.tenant, queued.ID)
	if err != nil || got.ApprovalCount != 0 || got.Status != store.ApprovalStatusPending {
		t.Fatalf("a credential that is no person changed the request: %+v, err=%v", got, err)
	}
	for _, gate := range gates {
		if status, body := doBearer(t, h.ts, http.MethodPost, gate.path, ownKey, "person-ok-"+gate.name, gate.body); status != gate.ok {
			t.Errorf("%s decided with a person's own key = %d %s, want %d", gate.name, status, body, gate.ok)
		}
	}
}

// seedMakerlessToken seeds a key that carries no record of who made it, like the key of a
// machine's sign-in.
func seedMakerlessToken(t *testing.T, ctx context.Context, st *store.Store, tenantID, subject string, scopes []string) string {
	t.Helper()
	return seedTokenRecord(t, ctx, st, store.APITokenRecord{TenantID: tenantID, Subject: subject, Scopes: scopes})
}

// parkGovernedProfile proposes a certificate rule that waits for a second person.
func parkGovernedProfile(t *testing.T, h *servedHarness, token, name string) string {
	t.Helper()
	status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles", token, "park-"+name,
		map[string]any{"name": name, "spec": map[string]any{"requires_approval": true, "max_validity": "24h"}})
	var parked struct {
		ApprovalID string `json:"approval_id"`
	}
	if status != http.StatusAccepted || json.Unmarshal(body, &parked) != nil || parked.ApprovalID == "" {
		t.Fatalf("park a governed rule = %d %s", status, body)
	}
	return parked.ApprovalID
}

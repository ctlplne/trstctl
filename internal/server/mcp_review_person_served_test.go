// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
)

type mcpAskedRow struct {
	ID           string `json:"id"`
	IntentDigest string `json:"intent_digest"`
	OwnRequest   bool   `json:"own_request"`
	Asked        []struct {
		Argument string `json:"argument"`
		Value    string `json:"value"`
	} `json:"asked"`
}

func (r mcpAskedRow) asks(argument, value string) bool {
	return slices.ContainsFunc(r.Asked, func(a struct {
		Argument string `json:"argument"`
		Value    string `json:"value"`
	}) bool {
		return a.Argument == argument && strings.Contains(a.Value, value)
	})
}

// One person runs the installation, and the assistant works with that person's token. What it
// asks for waits in the console, says what it would do, and is decided there by the person:
// not by the token, which the assistant holds. A second request about other certificates does
// not withdraw the first.
func TestServedTheOnlyOperatorDecidesWhatTheirAssistantAsksFor(t *testing.T) {
	const clientID = "trstctl-ui"
	idp := newMockIdP(t, clientID)
	console := httptest.NewUnstartedServer(nil)
	defer console.Close()
	baseURL := "http://" + console.Listener.Addr().String()
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) {
		d.AIRateMax = 100
		d.OIDC = config.OIDC{Enabled: true, Issuer: idp.issuer, ClientID: clientID,
			AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token", RedirectURI: baseURL + "/auth/callback",
			JWKSJSON: idp.jwksJSON(t), SessionSecretFile: t.TempDir() + "/session.secret", SessionTTL: "1h", TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"admin"}}
	})
	console.Config.Handler = h.ts.Config.Handler
	console.Start()
	idp.registerUser("alice", "alice", map[string]any{"tenant": h.tenant, "auth_time": time.Now().Unix()})
	jar := newJar()
	servedOIDCLoginF263(t, baseURL, idp, jar, "alice")
	person := func(method, path, key string, body any, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if body == nil {
			raw = nil
		}
		status, answer := mutateViaSession(t, baseURL, jar, method, path, raw, key)
		if status != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, status, answer, want)
		}
		return answer
	}
	person(http.MethodPut, "/api/v1/tenant/single-operator", "alone", map[string]any{"enabled": true}, http.StatusOK)
	assistant := seedScopedTokenSubject(t, h.store, h.tenant, "alice", "*")

	const one, two = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	revoke := func(certificate string) (int, mcpWriteResult) {
		t.Helper()
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_bulk_revoke_certificates", assistant, "revoke-"+certificate,
			map[string]any{"body": map[string]any{"certificate_ids": []string{certificate}, "reason": "superseded"}})
		var got mcpWriteResult
		_ = json.Unmarshal(raw, &got)
		return status, got
	}
	queue := func() map[string]mcpAskedRow {
		t.Helper()
		var list struct{ Items []mcpAskedRow }
		if err := json.Unmarshal(person(http.MethodGet, "/api/v1/approval-requests?status=pending", "", nil, http.StatusOK), &list); err != nil {
			t.Fatal(err)
		}
		rows := map[string]mcpAskedRow{}
		for _, row := range list.Items {
			rows[row.ID] = row
		}
		return rows
	}
	status, first := revoke(one)
	if status != http.StatusAccepted || first.Outcome != "proposed" {
		t.Fatalf("the assistant's request = %d %+v", status, first)
	}
	if _, second := revoke(two); second.ApprovalRequestID == "" || second.ApprovalRequestID == first.ApprovalRequestID {
		t.Fatalf("the second request = %+v", second)
	}
	rows := queue()
	row := rows[first.ApprovalRequestID]
	if len(rows) != 2 || !row.OwnRequest || !row.asks("certificate ids", one) || !row.asks("reason", "superseded") {
		t.Fatalf("the person reads %+v among %d requests", row, len(rows))
	}

	decision := "/api/v1/approval-requests/" + row.ID + "/approvals"
	alone := map[string]any{"intent_digest": row.IntentDigest, "single_operator": true}
	if status, body := doBearer(t, h.ts, http.MethodPost, decision, assistant, "by-token", alone); status != http.StatusForbidden || !strings.Contains(string(body), "console") {
		t.Fatalf("the assistant's token approved for its owner: %d %s", status, body)
	}
	person(http.MethodPost, decision, "plain", map[string]any{"intent_digest": row.IntentDigest}, http.StatusForbidden)
	person(http.MethodPost, decision, "alone-decides", alone, http.StatusOK)
	if status, done := revoke(one); status/100 != 2 || done.Outcome == "proposed" {
		t.Fatalf("after the approval = %d %+v", status, done)
	}
	if rows := queue(); len(rows) != 1 {
		t.Fatalf("%d requests wait, want the second one", len(rows))
	}

	// Who is no administrator learns that something waits for one.
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "operator", "certs:issue", "identities:read")
	var list struct {
		Items   []mcpAskedRow
		Waiting int `json:"awaiting_administrator"`
	}
	if status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", operator, "", nil); status != http.StatusOK ||
		json.Unmarshal(raw, &list) != nil || len(list.Items) != 0 || list.Waiting != 1 {
		t.Fatalf("an operator reads %d %s", status, raw)
	}
}

// Some changes need an approval of their own. The assistant's approved request then answers
// with that second request, and goes through when it is decided too. The first approval was
// used up, and every repetition ended with "no completed receipt".
func TestServedAnApprovedAssistantRequestWaitsForTheChangesOwnApproval(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) {
		d.RequireApproval, d.RequiredApprovals = true, 1
		d.AIRateMax = 100
	})
	assistant := seedScopedTokenSubject(t, h.store, h.tenant, "assistant", "identities:read", "identities:write", "certs:revoke", "certs:request")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	identity := mcpGateIdentity(t, h, "second-approval", orchestrator.StateDeployed)
	revoke := func() (int, mcpWriteResult, []byte) {
		t.Helper()
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_transition_identity", assistant, "revoke-it", map[string]any{
			"path_params": map[string]string{"id": identity.ID}, "body": map[string]string{"to": "revoked", "reason": "superseded"},
		})
		var got mcpWriteResult
		_ = json.Unmarshal(raw, &got)
		return status, got, raw
	}
	approve := func(id string) mcpAskedRow {
		t.Helper()
		status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
		var list struct{ Items []mcpAskedRow }
		if status != http.StatusOK || json.Unmarshal(raw, &list) != nil {
			t.Fatalf("queue = %d %s", status, raw)
		}
		for _, row := range list.Items {
			if row.ID != id {
				continue
			}
			if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+id+"/approvals", reviewer, "approve-"+id,
				map[string]any{"intent_digest": row.IntentDigest}); status != http.StatusOK {
				t.Fatalf("approve %s = %d %s", id, status, body)
			}
			return row
		}
		t.Fatalf("request %s does not wait", id)
		return mcpAskedRow{}
	}
	status, asked, raw := revoke()
	if status != http.StatusAccepted || asked.ApprovalRequestID == "" {
		t.Fatalf("the assistant's request = %d %s", status, raw)
	}
	if row := approve(asked.ApprovalRequestID); !row.asks("to", "revoked") || !row.asks("reason", "superseded") || !row.asks("id", identity.Name) {
		t.Fatalf("the reviewer reads %+v", row.Asked)
	}
	status, own, raw := revoke()
	if status != http.StatusAccepted || own.ApprovalRequestID == "" || own.ApprovalRequestID == asked.ApprovalRequestID || !strings.Contains(own.Text, "approval of its own") {
		t.Fatalf("the change's own approval = %d %s", status, raw)
	}
	approve(own.ApprovalRequestID)
	if status, done, raw := revoke(); status != http.StatusOK || done.Outcome == "proposed" {
		t.Fatalf("after both approvals = %d %s", status, raw)
	}
	if got, err := h.store.GetIdentity(t.Context(), h.tenant, identity.ID); err != nil || got.Status != string(orchestrator.StateRevoked) {
		t.Fatalf("the identity is %s (%v), want revoked", got.Status, err)
	}
}

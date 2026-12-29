// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// makeAssistantKey makes a key for an assistant as a person does, over the API.
func makeAssistantKey(t *testing.T, h *servedHarness, maker, name string, scopes ...string) (key, id string) {
	t.Helper()
	status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", maker, "assistant-key-"+name,
		map[string]any{"subject": name, "scopes": scopes, "assistant": true})
	var made struct {
		ID        string `json:"id"`
		Token     string `json:"token"`
		Subject   string `json:"subject"`
		MintedBy  string `json:"minted_by"`
		Assistant bool   `json:"assistant"`
		ExpiresAt string `json:"expires_at"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &made) != nil {
		t.Fatalf("make an assistant key: %d %s", status, raw)
	}
	if !made.Assistant || made.Subject != "assistant:"+name || made.MintedBy == "" || made.ExpiresAt == "" || !strings.HasPrefix(made.Token, "trsta_") {
		t.Fatalf("assistant key = %s", raw)
	}
	return made.Token, made.ID
}

// A key for an assistant, with every scope its maker holds, reads through the assistant
// interface and proposes changes there. It does nothing anywhere else.
func TestServedAssistantKeyIsNotAKeyForEverythingElse(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	maker := seedScopedTokenSubject(t, h.store, h.tenant, "assistant-maker", "*")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "assistant-other-admin", "*")
	// Every permission that the maker may hand on.
	key, id := makeAssistantKey(t, h, maker, "chat", "certs:read", "certs:issue", "identities:read", "identities:write",
		"owners:read", "owners:write", "secrets:read", "secrets:write", "access:read", "access:write", "keys:approve", "audit:read", "graph:read")

	refused := func(name, method, path, header, value string, body any) {
		t.Helper()
		status, raw := assistantRaw(t, h, method, path, header, value, "elsewhere-"+name, body)
		if status != http.StatusForbidden || !strings.Contains(raw, "key for an assistant") {
			t.Errorf("%s: %s %s = %d %s, want 403 saying that this is a key for an assistant", name, method, path, status, raw)
		}
	}
	bearer := "Bearer " + key
	for name, request := range map[string]struct{ method, path string }{
		"secret value":    {http.MethodGet, "/api/v1/secrets/store/app/db-password"},
		"certificates":    {http.MethodGet, "/api/v1/certificates"},
		"approval queue":  {http.MethodGet, "/api/v1/approval-requests"},
		"approve":         {http.MethodPost, "/api/v1/approval-requests/11111111-1111-4111-8111-111111111111/approvals"},
		"new access key":  {http.MethodPost, "/api/v1/access/api-tokens"},
		"owner":           {http.MethodPost, "/api/v1/owners"},
		"own session":     {http.MethodDelete, "/api/v1/secrets/sessions/current"},
		"ai query":        {http.MethodPost, "/api/v1/ai/query"},
		"vault path":      {http.MethodGet, "/v1/secret/data/app/db-password"},
		"scim":            {http.MethodGet, "/scim/v2/Users"},
		"browser session": {http.MethodGet, "/auth/me"},
		"public document": {http.MethodGet, "/api/v1/openapi.json"},
		"other method":    {http.MethodDelete, "/api/v1/mcp/tools"},
		"path sibling":    {http.MethodGet, "/api/v1/mcp/toolsx"},
	} {
		refused(name, request.method, request.path, "Authorization", bearer, nil)
	}
	refused("vault header", http.MethodGet, "/v1/secret/data/app/db-password", "X-Vault-Token", key, nil)
	refused("vault header on the tools", http.MethodGet, "/api/v1/mcp/tools", "X-Vault-Token", key, nil)

	// An older release looks a bearer up as an access key, by this hash. It finds nothing.
	accessHash, err := auth.HashAPIToken([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.LookupAPITokenByHash(context.Background(), accessHash); !store.IsNotFound(err) {
		t.Fatalf("the key answers the lookup of an access key: %v", err)
	}

	status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", key, "", nil)
	var listing struct {
		Tools []string `json:"tools"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &listing) != nil || len(listing.Tools) == 0 {
		t.Fatalf("tool list: %d %s", status, raw)
	}
	for _, tool := range listing.Tools {
		if strings.Contains(tool, "approve") || tool == "rest_create_api_token" {
			t.Errorf("an assistant key is offered %q", tool)
		}
	}
	call := func(tool, idem string, args map[string]any) (int, string) {
		t.Helper()
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, key, idem, args)
		return status, string(raw)
	}
	if status, body := call("rest_list_owners", "", nil); status != http.StatusOK {
		t.Fatalf("read through a tool: %d %s", status, body)
	}

	// The bridge starts and calls with this key alone.
	var in, out bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rest_list_owners","arguments":{}}}` + "\n")
	env := cli.Env{Server: h.ts.URL, Token: key, HTTPClient: h.ts.Client()}
	var warnings bytes.Buffer
	if exit := cli.Run(t.Context(), []string{"mcp", "serve", "--tools", "all"}, env, &in, &out, &warnings); exit != 0 ||
		strings.Contains(out.String(), `"isError":true`) || strings.Contains(out.String(), `"error":{`) || warnings.Len() != 0 {
		t.Fatalf("the bridge with an assistant key: exit %d, warnings %q, %d bytes", exit, warnings.String(), out.Len())
	}

	// A change that a person's own key would make at once is a proposal here.
	owners := func() int {
		list, err := h.store.ListOwners(context.Background(), h.tenant)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	before := owners()
	create := map[string]any{"body": map[string]any{"kind": "team", "name": "Payments", "email": "payments@example.test"}}
	status, body := call("rest_create_owner", "assistant-owner", create)
	var proposal struct {
		Outcome string `json:"outcome"`
		Request string `json:"approval_request_id"`
	}
	if status != http.StatusAccepted || json.Unmarshal([]byte(body), &proposal) != nil || proposal.Outcome != "proposed" || owners() != before {
		t.Fatalf("create owner = %d %s, owners %d, want a proposal and %d", status, body, owners(), before)
	}
	// The person who made the key does not decide its proposal as a second person.
	decide := func(reviewer, idem string) int {
		t.Helper()
		row := servedApprovalRow(t, h, reviewer, proposal.Request)
		status, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+proposal.Request+"/approvals", reviewer, idem,
			map[string]any{"intent_digest": row.Digest})
		return status
	}
	if status := decide(maker, "assistant-own"); status < 400 {
		t.Fatalf("the maker of the key approved its proposal: %d", status)
	}
	if status := decide(other, "assistant-second"); status >= 300 {
		t.Fatalf("a second person could not approve: %d", status)
	}
	if status, body := call("rest_create_owner", "assistant-owner", create); status != http.StatusCreated || owners() != before+1 {
		t.Fatalf("the approved call = %d %s, owners %d", status, body, owners())
	}

	// The record names the assistant.
	var called bool
	if err := h.log.Replay(context.Background(), 0, func(e events.Event) error {
		called = called || (e.TenantID == h.tenant && e.Type == "mcp.tool.rest" && strings.Contains(string(e.Data), `"assistant:chat"`))
		return nil
	}); err != nil || !called {
		t.Fatalf("no record of a call under assistant:chat (%v)", err)
	}

	if status, raw := doBearer(t, h.ts, http.MethodDelete, "/api/v1/access/api-tokens/"+id, maker, "assistant-revoke", nil); status != http.StatusNoContent {
		t.Fatalf("revoke the key: %d %s", status, raw)
	}
	if status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", key, "", nil); status != http.StatusUnauthorized {
		t.Fatalf("a revoked key = %d %s, want 401", status, raw)
	}

	// Nobody takes an assistant's name for an ordinary access key.
	status, raw = doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", maker, "assistant-name",
		map[string]any{"subject": "assistant:chat", "scopes": []string{"certs:read"}})
	if status != http.StatusForbidden && status != http.StatusBadRequest {
		t.Fatalf("an access key under an assistant's name = %d %s", status, raw)
	}
}

func assistantRaw(t *testing.T, h *servedHarness, method, path, header, value, idem string, body any) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, h.ts.URL+path, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(header, value)
	req.Header.Set("Idempotency-Key", idem)
	res, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			return res.StatusCode, out.String()
		}
	}
}

type servedApproval struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Digest string `json:"intent_digest"`
}

// servedApprovalRow reads one request from the queue as reviewer.
func servedApprovalRow(t *testing.T, h *servedHarness, reviewer, id string) servedApproval {
	t.Helper()
	status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?limit=100", reviewer, "", nil)
	var queue struct{ Items []servedApproval }
	if status != http.StatusOK || json.Unmarshal(raw, &queue) != nil {
		t.Fatalf("read the queue: %d %s", status, raw)
	}
	for _, row := range queue.Items {
		if row.ID == id {
			return row
		}
	}
	t.Fatalf("request %s is not in the queue: %s", id, raw)
	return servedApproval{}
}

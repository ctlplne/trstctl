// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedApprovalPagesKeepDomainAndRestrictedEnvironmentBoundaries(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), withMCPWriteToolsEnabled(), func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
	})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "domain-admin", "*")
	delegated := seedScopedTokenSubject(t, h.store, h.tenant, "owner-steward", "owners:read", "owners:write")
	cert := seedScopedTokenSubject(t, h.store, h.tenant, "certificate-only", "certs:issue")
	krl := seedScopedTokenSubject(t, h.store, h.tenant, "krl-only", "ssh:krl.adopt")
	author := seedScopedTokenSubject(t, h.store, h.tenant, "rotation-author", "secrets:read", "secrets:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "rotation-reviewer", "secrets:read", "secrets:write")
	const path = "/api/v1/approval-requests?status=pending&limit=1"
	// A blank page must not supply a cursor pointing at a hidden record.
	page := func(token, cursor, want string) string {
		t.Helper()
		target := path
		if cursor != "" {
			target += "&cursor=" + url.QueryEscape(cursor)
		}
		code, b := doBearer(t, h.ts, http.MethodGet, target, token, "", nil)
		var response struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			Next string `json:"next_cursor"`
		}
		if code != http.StatusOK || json.Unmarshal(b, &response) != nil {
			t.Fatalf("read approval queue HTTP %d", code)
		}
		if want == "" {
			if len(response.Items) != 0 || response.Next != "" {
				t.Fatal("hidden row appeared in page or cursor")
			}
			return ""
		}
		if len(response.Items) != 1 || response.Items[0].ID != want {
			t.Fatalf("wrong visible row, expected %s", want)
		}
		raw, err := base64.RawURLEncoding.DecodeString(response.Next)
		if err != nil || !strings.HasSuffix(string(raw), "\x00"+want) {
			t.Fatal("cursor must name the last visible row")
		}
		return response.Next
	}
	call := func(token, method, target, key string, body any, want int) []byte {
		t.Helper()
		code, raw := secretsReqKey(t, h, method, target, token, key, body)
		if code != want {
			t.Fatalf("%s %s HTTP %d want %d", method, target, code, want)
		}
		return raw
	}
	call(admin, http.MethodPost, "/api/v1/secrets/projects", "project", map[string]any{"slug": "approvaltest", "environments": []any{map[string]any{"slug": "public"}, map[string]any{"slug": "prod", "restricted": true}}}, http.StatusCreated)
	call(admin, http.MethodPut, "/api/v1/secrets/projects/approvaltest/members/rotation-author", "grant", map[string]any{"role": "developer", "environments": []string{"prod"}}, http.StatusOK)
	rotate := func(name string) string {
		t.Helper()
		base := "/api/v1/secrets/store"
		call(author, http.MethodPost, base, "create-"+name, map[string]any{"name": "approvaltest/" + name + "/db", "value": "first"}, http.StatusCreated)
		raw := call(author, http.MethodPut, base+"/approvaltest/"+name+"/db", "rotate-"+name, map[string]any{"value": "second"}, http.StatusForbidden)
		match := regexp.MustCompile(`request_id=([0-9a-f-]{36})`).FindSubmatch(raw)
		if len(match) != 2 {
			t.Fatal("rotation did not produce an approval request")
		}
		return string(match[1])
	}
	open := rotate("public")
	restricted := rotate("prod")
	owner := servedCreateID(t, h, delegated, "domain-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "review-me"})
	proposal := proposeOwnerDeletion(t, h, delegated, admin, owner, "domain-delete")
	// Only the administrator can see the newest MCP approval. Even a wildcard
	// grant alone does not give membership in the prod environment.
	next := page(admin, "", proposal.ID)
	page(admin, next, open)
	page(cert, "", "")
	page(krl, "", "")
	code, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_list_approval_requests", krl, "krl-queue", map[string]any{"query": map[string]string{"status": "pending", "limit": "1"}})
	if code != http.StatusOK {
		t.Errorf("KRL reviewer has no MCP queue, HTTP %d", code)
	}
	next = page(reviewer, "", open)
	page(reviewer, next, "")
	next = page(author, "", restricted)
	page(author, next, open)
}

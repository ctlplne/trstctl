// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// A person makes the key of their own assistant where they make their other keys: it reads
// unless the organization lets it propose, never does more than they may, is theirs for
// administrators to see, and goes when they go.
func TestServedPeopleMakeTheKeyOfTheirOwnAssistant(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "keys-admin", "*")
	people := map[string]string{}
	for subject, name := range map[string]string{"dev-alice": "Alice Ng", "dev-bob": "Bob Roy"} {
		if status, body := secretsReq(t, h, http.MethodPut, "/api/v1/access/members/"+subject, admin,
			map[string]any{"display_name": name, "roles": []string{"viewer"}}); status != http.StatusOK {
			t.Fatalf("add member = %d %s", status, body)
		}
		people[subject] = seedScopedTokenSubject(t, h.store, h.tenant, subject, "certs:read", "owners:read")
	}
	alice, bob := people["dev-alice"], people["dev-bob"]
	create := func(token string, request map[string]any) (int, []byte) {
		return secretsReq(t, h, http.MethodPost, "/api/v1/access/own-api-keys", token, request)
	}
	expect := func(what string, status int, body []byte, want int, says string) {
		t.Helper()
		if status != want || !strings.Contains(string(body), says) {
			t.Fatalf("%s = %d %s, want %d saying %q", what, status, body, want, says)
		}
	}

	status, body := create(alice, map[string]any{"assistant": true, "name": "chat"})
	var key struct {
		ID, Subject, Token string
		MintedBy           string    `json:"minted_by"`
		Scopes             []string  `json:"scopes"`
		ExpiresAt          time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &key); err != nil || status != http.StatusCreated || key.Subject != "assistant:chat" ||
		key.MintedBy != "dev-alice" || !strings.HasPrefix(key.Token, "trsta_") {
		t.Fatalf("own assistant key = %d %s", status, body)
	}
	// The maker's own access key holds two scopes; the assistant gets no more.
	slices.Sort(key.Scopes)
	if !slices.Equal(key.Scopes, []string{"certs:read", "owners:read"}) {
		t.Fatalf("scopes without a choice = %v", key.Scopes)
	}
	if life := time.Until(key.ExpiresAt); life <= 0 || life > 30*24*time.Hour {
		t.Fatalf("assistant key lasts %s, want at most the limit for own keys", life)
	}
	tool := func(token, name string) (int, []byte) {
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+name, token, "", map[string]any{})
		return status, raw
	}
	status, body = tool(key.Token, "rest_list_owners")
	expect("a read through a tool", status, body, http.StatusOK, "")
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/certificates", key.Token, nil)
	expect("the key outside the assistant interface", status, body, http.StatusForbidden, "key for an assistant")
	status, body = create(key.Token, map[string]any{"assistant": true, "name": "second"})
	expect("an assistant makes a key", status, body, http.StatusForbidden, "key for an assistant")

	status, body = create(alice, map[string]any{"assistant": true, "name": "writer", "scopes": []string{"certs:request"}})
	expect("a change under the reading rule", status, body, http.StatusForbidden, "")
	status, body = create(bob, map[string]any{"assistant": true, "name": "chat"})
	expect("the name of another person's assistant", status, body, http.StatusConflict, "choose another name")
	status, body = create(alice, map[string]any{"name": "chat", "scopes": []string{"certs:read"}})
	expect("a name without an assistant", status, body, http.StatusBadRequest, "assistant: true")
	job := seedScopedTokenSubject(t, h.store, h.tenant, "build-job", "certs:read")
	status, body = create(job, map[string]any{"assistant": true})
	expect("a job makes an assistant key", status, body, http.StatusForbidden, "only a signed-in person")

	// It is listed as the person's and, for an administrator, with who made it.
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/access/own-api-keys", alice, nil)
	expect("own keys", status, body, http.StatusOK, `"assistant:chat"`)
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/access/own-api-keys", bob, nil)
	if status != http.StatusOK || strings.Contains(string(body), "assistant:chat") {
		t.Fatalf("another person's list = %d %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/access/api-tokens?subject=assistant:chat", admin, nil)
	expect("an administrator's list", status, body, http.StatusOK, `"minted_by_person":"Alice Ng"`)
	status, body = secretsReq(t, h, http.MethodDelete, "/api/v1/access/own-api-keys/"+key.ID, bob, nil)
	expect("revoke another person's assistant key", status, body, http.StatusNotFound, "")

	// The second switch: off leaves assistant keys to administrators; a change that leaves
	// the switch out keeps it.
	rule := func(request map[string]any, want string) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodPut, "/api/v1/access/personal-keys", admin, request)
		expect("set the rule", status, body, http.StatusOK, `"assistant_keys":"`+want+`"`)
	}
	rule(map[string]any{"enabled": true, "assistant_keys": "off"}, "off")
	rule(map[string]any{"enabled": true, "max_lifetime_days": 10}, "off")
	status, body = create(alice, map[string]any{"assistant": true, "name": "third"})
	expect("with the switch off", status, body, http.StatusForbidden, "only administrators")
	status, body = create(alice, map[string]any{"scopes": []string{"certs:read"}})
	expect("an ordinary own key with the switch off", status, body, http.StatusCreated, "")
	rule(map[string]any{"enabled": true, "assistant_keys": "propose"}, "propose")
	status, body = create(alice, map[string]any{"assistant": true, "name": "writer", "scopes": []string{"owners:write"}})
	expect("more than the person may do", status, body, http.StatusForbidden, "")
	rule(map[string]any{"enabled": false}, "propose")
	status, body = create(alice, map[string]any{"assistant": true, "name": "third"})
	expect("with own keys off", status, body, http.StatusForbidden, "switched personal access keys off")

	// A role that no longer reads certificates takes that from the assistant too.
	if status, body := secretsReq(t, h, http.MethodPut, "/api/v1/access/members/dev-alice", admin,
		map[string]any{"display_name": "Alice Ng", "roles": []string{"secrets-reader"}}); status != http.StatusOK {
		t.Fatalf("change role = %d %s", status, body)
	}
	status, body = tool(key.Token, "rest_list_certificates")
	expect("a read the person lost", status, body, http.StatusForbidden, "")
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/access/members/dev-alice/offboard", admin, map[string]any{"reason": "left"}); status != http.StatusOK {
		t.Fatalf("offboard = %d %s", status, body)
	}
	status, body = tool(key.Token, "rest_list_owners")
	expect("the assistant of a person who left", status, body, http.StatusUnauthorized, "")

}

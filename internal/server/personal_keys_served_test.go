// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// A person makes keys for themselves, with no more than their own rights, for
// no longer than the organization allows, and the keys go when the person goes.
func TestServedPeopleMakeTheirOwnAccessKeys(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "personal keys")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "keys-admin", "*")
	if status, body := secretsReq(t, h, http.MethodPut, "/api/v1/access/members/dev-alice", admin,
		map[string]any{"display_name": "Alice", "roles": []string{"viewer"}}); status != http.StatusOK {
		t.Fatalf("add member = %d %s", status, body)
	}
	alice := seedScopedTokenSubject(t, h.store, h.tenant, "dev-alice", "certs:read")

	create := func(token string, request map[string]any) (int, []byte) {
		return secretsReq(t, h, http.MethodPost, "/api/v1/access/own-api-keys", token, request)
	}
	status, body := create(alice, map[string]any{"scopes": []string{"certs:read"}})
	var key struct {
		ID        string    `json:"id"`
		Subject   string    `json:"subject"`
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &key); err != nil || status != http.StatusCreated || key.Subject != "dev-alice" {
		t.Fatalf("own key = %d %s", status, body)
	}
	if life := time.Until(key.ExpiresAt); life <= 0 || life > 30*24*time.Hour {
		t.Fatalf("own key lasts %s, want at most 30 days", life)
	}
	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/certificates", key.Token, nil); status != http.StatusOK {
		t.Fatalf("own key reads certificates = %d %s", status, body)
	}
	if status, body := create(alice, map[string]any{"scopes": []string{"certs:issue"}}); status != http.StatusForbidden {
		t.Fatalf("a scope beyond the person = %d %s", status, body)
	}
	if status, body := create(alice, map[string]any{"scopes": []string{"certs:read"}, "expires_at": time.Now().Add(31 * 24 * time.Hour)}); status != http.StatusUnprocessableEntity {
		t.Fatalf("a life beyond the limit = %d %s", status, body)
	}
	job := seedScopedTokenSubject(t, h.store, h.tenant, "build-job", "certs:read")
	if status, body := create(job, map[string]any{"scopes": []string{"certs:read"}}); status != http.StatusForbidden {
		t.Fatalf("a job makes itself a key = %d %s", status, body)
	}

	// The list says what a key can really do when the person's roles give less.
	seedScopedTokenSubject(t, h.store, h.tenant, "dev-alice", "certs:read", "certs:issue")
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/access/own-api-keys", alice, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"effective_scopes":["certs:read"]`)) || bytes.Contains(body, []byte("build-job")) {
		t.Fatalf("own keys = %d %s", status, body)
	}

	other := seedScopedTokenSubject(t, h.store, h.tenant, "keys-admin", "certs:read")
	if status, body := secretsReq(t, h, http.MethodDelete, "/api/v1/access/own-api-keys/"+key.ID, other, nil); status != http.StatusNotFound {
		t.Fatalf("revoke another person's key = %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodPut, "/api/v1/access/personal-keys", admin, map[string]any{"enabled": false}); status != http.StatusOK {
		t.Fatalf("switch off = %d %s", status, body)
	}
	if status, body := create(alice, map[string]any{"scopes": []string{"certs:read"}}); status != http.StatusForbidden || !bytes.Contains(body, []byte("switched personal access keys off")) {
		t.Fatalf("after switching off = %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/access/members/dev-alice/offboard", admin, map[string]any{"reason": "left"}); status != http.StatusOK {
		t.Fatalf("offboard = %d %s", status, body)
	}
	if status, _ := secretsReq(t, h, http.MethodGet, "/api/v1/certificates", key.Token, nil); status != http.StatusUnauthorized {
		t.Fatalf("the key of a person who left answered %d", status)
	}
}

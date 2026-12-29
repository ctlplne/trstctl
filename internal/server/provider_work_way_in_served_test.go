// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// A work session sets up nothing that would let its operator back in: a trust source with a key
// of their own is refused. What the operator still holds when the customer ends the session is
// ended with it, and the session says so.
func TestServedWorkSessionLeavesNoWayIn(t *testing.T) {
	h, work, call, customer := providerWorkspace(t, func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{Enabled: true, TrustDomain: "ci.example.org", DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour}
	})
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	jwk, err := crypto.PublicJWK(key.Public(), "op-key")
	if err != nil {
		t.Fatal(err)
	}
	code, body := call(http.MethodPost, "/api/v1/workloads/attester-trust-sources", "way-in-source", map[string]any{
		"name": "build", "method": "github_oidc", "issuer": "https://token.actions.githubusercontent.com", "audience": "trstctl",
		"jwks": map[string]any{"keys": []any{jwk}}, "self_authenticating": true, "allowed_owner_ids": []string{servedGitHubOwnerID}})
	if code != http.StatusForbidden {
		t.Errorf("a work session registers a trust source of its own = %d %.300s, want 403", code, body)
	}

	theirs := func(method, path, idem string, body any, want int) []byte {
		t.Helper()
		code, raw := doBearer(t, h.ts, method, path, customer, idem, body)
		if code != want {
			t.Fatalf("%s %s = %d %.300s, want %d", method, path, code, raw, want)
		}
		return raw
	}
	theirs(http.MethodPost, "/api/v1/secrets/projects", "way-in-project", map[string]any{"slug": "payments",
		"admins": []string{"boss@customer.example"}, "environments": []any{map[string]any{"slug": "prod", "restricted": true}}}, http.StatusCreated)
	member := url.PathEscape("op@msp.example (provider)")
	theirs(http.MethodPut, "/api/v1/secrets/projects/payments/members/"+member, "way-in-member",
		map[string]any{"role": "developer", "environments": []string{"prod"}}, http.StatusOK)
	theirs(http.MethodPost, "/api/v1/tenant/provider-work/"+work.ID+"/end", "way-in-end", nil, http.StatusOK)

	if raw := theirs(http.MethodGet, "/api/v1/secrets/projects/payments", "", nil, http.StatusOK); strings.Contains(string(raw), "op@msp.example") {
		t.Errorf("the operator stays a member of the project after the session ended: %s", raw)
	}
	if raw := theirs(http.MethodGet, "/api/v1/tenant/provider-permissions", "", nil, http.StatusOK); !strings.Contains(string(raw), "1 project memberships") {
		t.Errorf("the session does not say what ended with it: %s", raw)
	}
}

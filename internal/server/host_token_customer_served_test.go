// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
)

// A customer whose administrators sign in through an identity provider has no
// member record. Their sign-in alone claims the tenant, and from then on a token
// of the deployment host decides nothing for them.
func TestServedHostTokenCannotOverrideAClaimedProviderCustomer(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	if _, err := h.store.SystemPool().Exec(t.Context(), `INSERT INTO provider_tenants (tenant_id, slug, name, status, created_at, updated_at)
		VALUES ($1, 'acme', 'Acme', 'active', now(), now())`, h.tenant); err != nil {
		t.Fatal(err)
	}
	admin := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "alice@customer.test", []string{"*"})
	hostToken, _ := mintHostToken(t, h, "pia@provider.test", "*")

	// Nobody has taken the tenant: the first setup is as easy as before.
	code, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/access/members/first@customer.test", hostToken, "setup-member",
		map[string]any{"roles": []string{"viewer"}})
	if code != http.StatusOK {
		t.Fatalf("unclaimed: host token adds a member = %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/members/first@customer.test/offboard", admin, "setup-member-leaves",
		map[string]any{}); code >= 300 {
		t.Fatalf("offboard the setup member = %d %s", code, body)
	}

	now := time.Now().UTC()
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplySSOSignInTx(t.Context(), tx, h.tenant, "ref-alice", "alice@customer.test", "Alice", "alice@customer.test",
			"oidc", []string{"admin"}, "group_rule", now, 1)
	}); err != nil {
		t.Fatal(err)
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/tenant/provider-permissions", admin, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"claimed":true`) {
		t.Fatalf("after an administrator's sign-in = %d %s, want claimed", code, body)
	}

	for name, call := range map[string]struct {
		method, path string
		body         map[string]any
	}{
		"permission": {http.MethodPut, "/api/v1/tenant/provider-permissions", map[string]any{"operations": map[string]string{"offboard": "allow"}}},
		"approval":   {http.MethodPost, "/api/v1/ca/ceremonies/5d0f5b0e-6f55-4d8a-9a50-6f3a2f1b9c11/approvals", map[string]any{}},
		"admin":      {http.MethodPut, "/api/v1/access/members/pia@provider.test", map[string]any{"roles": []string{"admin"}}},
		"token":      {http.MethodPost, "/api/v1/access/api-tokens", map[string]any{"subject": "pia@provider.test", "scopes": []string{"access:write"}}},
	} {
		code, body := doBearer(t, h.ts, call.method, call.path, hostToken, "claimed-"+name, call.body)
		if code != http.StatusForbidden || !strings.Contains(string(body), "host_cli") {
			t.Errorf("claimed customer, host token, %s = %d %s, want 403 naming the host origin", name, code, body)
		}
	}
}

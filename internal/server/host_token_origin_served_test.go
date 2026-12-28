// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/store"
)

// mintHostToken mints a token the way `trstctl token create` does: through the
// orchestrator under the fixed host-command actor.
func mintHostToken(t *testing.T, h *servedHarness, subject string, scopes ...string) (string, store.APITokenRecord) {
	t.Helper()
	ctx := events.ContextWithActor(context.Background(), events.Actor{Subject: eventspec.LocalTokenCreateActor})
	rec, raw, err := h.srv.orch.CreateAPIToken(ctx, h.tenant, subject, scopes, nil)
	if err != nil {
		t.Fatalf("mint a host token: %v", err)
	}
	token := secrettext.String(raw)
	secret.Wipe(raw)
	return token, rec
}

type tokenListView struct {
	Items []struct {
		ID       string `json:"id"`
		Subject  string `json:"subject"`
		MintedBy string `json:"minted_by"`
		Origin   string `json:"origin"`
	} `json:"items"`
}

func listTokenOrigins(t *testing.T, h *servedHarness, admin string) map[string]string {
	t.Helper()
	code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/access/api-tokens?include_revoked=true&limit=100", admin, "", nil)
	var view tokenListView
	if code != http.StatusOK || json.Unmarshal(body, &view) != nil {
		t.Fatalf("list tokens = HTTP %d %s", code, body)
	}
	out := map[string]string{}
	for _, item := range view.Items {
		out[item.ID] = item.Origin
	}
	return out
}

func tokenCreatedPayloads(t *testing.T, h *servedHarness) map[string]projections.APITokenCreated {
	t.Helper()
	out := map[string]projections.APITokenCreated{}
	if err := h.log.Replay(context.Background(), 0, func(ev events.Event) error {
		if ev.TenantID != h.tenant || ev.Type != projections.EventAPITokenCreated {
			return nil
		}
		var pl projections.APITokenCreated
		if err := json.Unmarshal(ev.Data, &pl); err != nil {
			return err
		}
		out[pl.ID] = pl
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// A token minted on the deployment host carries a durable origin that the
// token list shows and the tenant's history records, and a child it mints
// through the API inherits it.
func TestServedHostMintedTokenCarriesVisibleOrigin(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "alice@customer.test", []string{"*"})

	// Bootstrap: the tenant has no member yet.
	hostToken, hostRec := mintHostToken(t, h, "bootstrap-admin", "*")
	if hostRec.Origin != store.APITokenOriginHostCLI {
		t.Fatalf("minted record origin = %q, want host_cli", hostRec.Origin)
	}
	origins := listTokenOrigins(t, h, admin)
	if origins[hostRec.ID] != "host_cli" {
		t.Fatalf("token list origin of the host token = %q, want host_cli (%v)", origins[hostRec.ID], origins)
	}

	// The tenant's history says it, and says the tenant was not yet claimed.
	pl := tokenCreatedPayloads(t, h)[hostRec.ID]
	if pl.Origin != "host_cli" || pl.TenantClaimed {
		t.Fatalf("bootstrap event origin=%q tenant_claimed=%v, want host_cli/false", pl.Origin, pl.TenantClaimed)
	}

	// A child minted with the host token through the API keeps the origin.
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", hostToken, "host-child",
		map[string]any{"subject": "bootstrap-admin", "scopes": []string{"access:write"}})
	if code != http.StatusCreated {
		t.Fatalf("host token minting a child = HTTP %d %s", code, body)
	}
	var child struct {
		ID     string `json:"id"`
		Origin string `json:"origin"`
	}
	if err := json.Unmarshal(body, &child); err != nil || child.Origin != "host_cli" {
		t.Fatalf("child create response origin = %q err=%v, want host_cli", child.Origin, err)
	}
	if got := listTokenOrigins(t, h, admin)[child.ID]; got != "host_cli" {
		t.Fatalf("child origin in the list = %q, want host_cli", got)
	}

	// A token the tenant's own administrator mints is api origin.
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", admin, "admin-child",
		map[string]any{"subject": "alice@customer.test", "scopes": []string{"access:read"}})
	var own struct {
		ID     string `json:"id"`
		Origin string `json:"origin"`
	}
	if code != http.StatusCreated || json.Unmarshal(body, &own) != nil || own.Origin != "api" {
		t.Fatalf("tenant-minted token = HTTP %d %s, want origin api", code, body)
	}

	// Once the tenant has a member, a host mint is recorded as such.
	claimTenant(t, h, "alice@customer.test")
	_, again := mintHostToken(t, h, "bootstrap-admin", "access:read")
	if pl := tokenCreatedPayloads(t, h)[again.ID]; pl.Origin != "host_cli" || !pl.TenantClaimed {
		t.Fatalf("recovery event origin=%q tenant_claimed=%v, want host_cli/true", pl.Origin, pl.TenantClaimed)
	}

	// The tenant's audit view shows the mint.
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/audit/events?type=api_token.created&q=host_cli", admin, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), "api_token.created") {
		t.Fatalf("audit search for host-minted tokens = HTTP %d %s", code, body)
	}
}

func claimTenant(t *testing.T, h *servedHarness, subject string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyTenantMemberUpsertedTx(t.Context(), tx, store.TenantMember{TenantID: h.tenant, Subject: subject,
			Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
}

// A host-minted token, and what it minted, can set the tenant's trust switches
// only while the tenant has no member. After that they answer 403 and only a
// credential the tenant minted may change them.
func TestServedHostTokenCannotChangeTrustSwitchesOfClaimedTenant(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "alice@customer.test", []string{"*"})
	hostToken, _ := mintHostToken(t, h, "bootstrap-admin", "*")
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", hostToken, "host-child-2",
		map[string]any{"subject": "bootstrap-admin", "scopes": []string{"*"}})
	var child struct {
		Token string `json:"token"`
	}
	if code != http.StatusCreated || json.Unmarshal(body, &child) != nil || child.Token == "" {
		t.Fatalf("mint child = HTTP %d %s", code, body)
	}

	type call struct {
		name, method, path string
		body               map[string]any
	}
	calls := []call{
		{"provider permissions", http.MethodPut, "/api/v1/tenant/provider-permissions", map[string]any{"operations": map[string]string{"offboard": "allow"}}},
		{"single operator", http.MethodPut, "/api/v1/tenant/single-operator", map[string]any{"enabled": true}},
		{"provider access policy", http.MethodPut, "/api/v1/provider-access/policy", map[string]any{"require_tenant_consent": true}},
	}

	// Unclaimed: the provider is setting the tenant up, so the host token may.
	for i, c := range calls {
		if code, body := doBearer(t, h.ts, c.method, c.path, hostToken, "unclaimed-"+c.name+string(rune('a'+i)), c.body); code != http.StatusOK {
			t.Fatalf("unclaimed tenant, host token, %s = HTTP %d %s, want 200", c.name, code, body)
		}
	}

	claimTenant(t, h, "alice@customer.test")

	for i, c := range calls {
		for who, token := range map[string]string{"host token": hostToken, "its child": child.Token} {
			code, body := doBearer(t, h.ts, c.method, c.path, token, "claimed-"+c.name+who+string(rune('a'+i)), c.body)
			if code != http.StatusForbidden || !strings.Contains(string(body), "host_cli") || !strings.Contains(string(body), "tenant minted") {
				t.Fatalf("claimed tenant, %s, %s = HTTP %d %s, want 403 naming the host origin", who, c.name, code, body)
			}
		}
	}
	// The customer's consent to a provider emergency grant is the customer's own.
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/provider-access/consents/grant-1", hostToken, "claimed-consent",
		map[string]any{"approve": true})
	if code != http.StatusForbidden || !strings.Contains(string(body), "a decision comes from a person: this access key was made on the server's host") {
		t.Fatalf("claimed tenant, host token casting the customer's consent = HTTP %d %s, want 403", code, body)
	}

	// The tenant's own administrator still can, and the refused changes did not land.
	for i, c := range calls {
		if code, body := doBearer(t, h.ts, c.method, c.path, admin, "admin-"+c.name+string(rune('a'+i)), c.body); code != http.StatusOK {
			t.Fatalf("tenant administrator, %s = HTTP %d %s, want 200", c.name, code, body)
		}
	}
}

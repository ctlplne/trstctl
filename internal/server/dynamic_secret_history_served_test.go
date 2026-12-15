// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// A caller can lose the entire HTTP reply. A new login must be able to
// locate the request without an ID, retry key, password or browser storage.
func TestServedDynamicLeaseHistoryAfterNewLogin(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {&leaseRotationDouble{}}}
	})
	registerServedTenant(t, h, "lease history tenant")
	startServedExternalCADispatcher(t, h)
	const base = "/api/v1/secrets/leases"
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "requester", "secrets:write")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "other", "secrets:read", "secrets:write")
	issue := func(who, key string) string {
		t.Helper()
		status, b := secretsReqKey(t, h, http.MethodPost, base, who, key, map[string]any{"provider": "pg-double", "role": "reporting", "ttl_seconds": 600})
		defer secret.Wipe(b)
		var got struct {
			ID string `json:"id"`
		}
		if status != http.StatusCreated || json.Unmarshal(b, &got) != nil || got.ID == "" {
			t.Fatalf("issue HTTP %d", status)
		}
		return got.ID
	}
	first := issue(writer, "history-earlier")
	unrelated := issue(other, "history-another")
	latest := issue(writer, "history-later")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "requester", "secrets:read")
	page := func(who, query, expected string) string {
		t.Helper()
		status, b := secretsReq(t, h, http.MethodGet, base+query, who, nil)
		defer secret.Wipe(b)
		var got struct {
			Items  []map[string]json.RawMessage `json:"items"`
			Cursor string                       `json:"next_cursor"`
		}
		if status != http.StatusOK || json.Unmarshal(b, &got) != nil || len(got.Items) != 1 {
			t.Fatalf("history HTTP %d, count %d", status, len(got.Items))
		}
		item := got.Items[0]
		for k := range item {
			switch k {
			case "id", "state", "provider", "role", "requested_at", "expires_at", "revocation_status":
			default:
				t.Fatal("history returned a field outside the metadata contract")
			}
		}
		var id string
		if json.Unmarshal(item["id"], &id) != nil || id != expected || string(item["provider"]) != `"pg-double"` || string(item["state"]) != `"active"` || len(item) != 7 {
			t.Fatal("wrong request or metadata")
		}
		return got.Cursor
	}
	cursor := page(reader, "?limit=1", latest)
	if cursor == "" || page(reader, "?limit=1&cursor="+url.QueryEscape(cursor), first) != "" {
		t.Fatal("older request missing or spurious next page")
	}
	if page(other, "", unrelated) != "" {
		t.Fatal("other requester's query includes extra entries")
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?cursor=invalid"} {
		if status, _ := secretsReq(t, h, http.MethodGet, base+query, reader, nil); status != http.StatusBadRequest {
			t.Errorf("%s returned HTTP %d", query, status)
		}
	}
	if status, _ := secretsReq(t, h, http.MethodGet, base, writer, nil); status != http.StatusForbidden {
		t.Errorf("write-only history HTTP %d", status)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// Response wrapping and the cubbyhole are the two Vault conveniences the shim
// still refused. Wrapping stores a one-time payload under a single-use wrapping
// token (the same durable, tenant-scoped share rows the native one-time share
// uses): lookup reports its creation time and TTL without consuming it, unwrap
// returns the payload exactly once. The cubbyhole is a per-token scratch space:
// another token cannot read it, listing shows a token's own paths, and delete
// removes one.
func TestServedVaultShimResponseWrappingAndCubbyhole(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "vault shim wrapping tenant")
	token := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	other := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")

	code, wrapped, raw := vaultShimRequest(t, h, token, http.MethodPost, "/v1/sys/wrapping/wrap", map[string]any{"password": "once-only"})
	if code != http.StatusOK {
		t.Fatalf("wrap: %d %s", code, raw)
	}
	wrapInfo, _ := wrapped["wrap_info"].(map[string]any)
	wrapToken, _ := wrapInfo["token"].(string)
	if wrapToken == "" || wrapInfo["ttl"] == nil || wrapInfo["creation_time"] == nil {
		t.Fatalf("wrap_info = %v; want token, ttl and creation_time: %s", wrapInfo, raw)
	}
	if bytes.Contains(raw, []byte("once-only")) {
		t.Fatal("wrap echoed the payload")
	}
	code, lookup, raw := vaultShimRequest(t, h, token, http.MethodPost, "/v1/sys/wrapping/lookup", map[string]any{"token": wrapToken})
	if code != http.StatusOK || lookup["data"].(map[string]any)["creation_ttl"] == nil {
		t.Fatalf("lookup: %d %s; want creation_ttl without consuming", code, raw)
	}
	code, unwrapped, raw := vaultShimRequest(t, h, token, http.MethodPost, "/v1/sys/wrapping/unwrap", map[string]any{"token": wrapToken})
	if code != http.StatusOK || unwrapped["data"].(map[string]any)["password"] != "once-only" {
		t.Fatalf("unwrap: %d %s", code, raw)
	}
	if code, _, raw := vaultShimRequest(t, h, token, http.MethodPost, "/v1/sys/wrapping/unwrap", map[string]any{"token": wrapToken}); code != http.StatusBadRequest {
		t.Fatalf("second unwrap: %d %s; want 400 (consumed)", code, raw)
	}
	head, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	auditCounts := map[string]int{}
	if err := h.log.ReplayTenantTypesThrough(t.Context(), h.tenant, 1, head,
		[]string{"secret.shared", "secret.share.viewed", "secret.access"}, func(event events.Event) error {
			auditCounts[event.Type]++
			if event.Type == "secret.access" {
				var payload struct {
					Principal string `json:"principal"`
					Action    string `json:"action"`
				}
				if err := json.Unmarshal(event.Data, &payload); err != nil {
					return err
				}
				if payload.Principal != "secrets-test" || (payload.Action != "wrap" && payload.Action != "unwrap") {
					t.Fatalf("wrap audit principal/action = %+v", payload)
				}
			}
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	if auditCounts["secret.shared"] != 1 || auditCounts["secret.share.viewed"] != 1 || auditCounts["secret.access"] != 2 {
		t.Fatalf("wrap audit counts = %v", auditCounts)
	}

	if code, _, raw := vaultShimRequest(t, h, token, http.MethodPost, "/v1/cubbyhole/scratch/note", map[string]any{"value": "mine"}); code != http.StatusNoContent {
		t.Fatalf("cubbyhole write: %d %s", code, raw)
	}
	code, got, raw := vaultShimRequest(t, h, token, http.MethodGet, "/v1/cubbyhole/scratch/note", nil)
	if code != http.StatusOK || got["data"].(map[string]any)["value"] != "mine" {
		t.Fatalf("cubbyhole read: %d %s", code, raw)
	}
	if code, _, raw := vaultShimRequest(t, h, other, http.MethodGet, "/v1/cubbyhole/scratch/note", nil); code != http.StatusNotFound {
		t.Fatalf("another token read the cubbyhole: %d %s", code, raw)
	}
	code, listed, raw := vaultShimRequest(t, h, token, "LIST", "/v1/cubbyhole/scratch", nil)
	keys, _ := listed["data"].(map[string]any)["keys"].([]any)
	if code != http.StatusOK || len(keys) != 1 || keys[0] != "note" {
		t.Fatalf("cubbyhole list: %d keys=%v %s", code, keys, raw)
	}
	if code, _, raw := vaultShimRequest(t, h, token, http.MethodDelete, "/v1/cubbyhole/scratch/note", nil); code != http.StatusNoContent {
		t.Fatalf("cubbyhole delete: %d %s", code, raw)
	}
	if code, _, _ := vaultShimRequest(t, h, token, http.MethodGet, "/v1/cubbyhole/scratch/note", nil); code != http.StatusNotFound {
		t.Fatalf("cubbyhole read after delete: %d; want 404", code)
	}
}

func TestServedVaultScratchPermissionQuotaAndRetirement(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "Vault scratch retention tenant")
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
	for _, target := range []string{"/v1/sys/wrapping/wrap", "/v1/cubbyhole/scratch/note"} {
		if code, _, raw := vaultShimRequest(t, h, reader, http.MethodPost, target, map[string]any{"value": "denied"}); code != http.StatusForbidden {
			t.Fatalf("%s permission = %d %s", target, code, raw)
		}
	}
	token := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	if code, _, raw := vaultShimRequest(t, h, token, http.MethodPost, "/v1/sys/wrapping/wrap", map[string]any{"value": strings.Repeat("a", 1<<16)}); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("wrap size limit = %d %s", code, raw)
	}
	for i := 0; i < 32; i++ {
		if code, _, raw := vaultShimRequest(t, h, token, http.MethodPut, fmt.Sprintf("/v1/cubbyhole/scratch/%d", i), map[string]any{"value": "sealed"}); code != http.StatusNoContent {
			t.Fatalf("cubbyhole entry %d = %d %s", i, code, raw)
		}
	}
	if code, _, raw := vaultShimRequest(t, h, token, http.MethodPut, "/v1/cubbyhole/scratch/overflow", map[string]any{"value": "sealed"}); code != http.StatusTooManyRequests {
		t.Fatalf("cubbyhole quota = %d %s", code, raw)
	}
	hash, err := auth.HashAPIToken([]byte(token))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := h.store.LookupAPITokenByHash(context.Background(), hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.orch.RevokeAPIToken(context.Background(), h.tenant, rec.ID, "operator retired bearer"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.GetVaultCubbyhole(context.Background(), h.tenant, hash, "scratch/0", rec.CreatedAt); err != store.ErrVaultCubbyholeNotFound {
		t.Fatalf("retired token scratch remains: %v", err)
	}
}

func TestServedVaultWrappingReplaysExplicitKey(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "Vault wrapping replay tenant")
	token := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	request := func(method, path, key, ttl string, body any) (int, map[string]any) {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(method, h.ts.URL+path, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Vault-Token", token)
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		if ttl != "" {
			req.Header.Set("X-Vault-Wrap-TTL", ttl)
		}
		res, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		var decoded map[string]any
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("%s %s returned invalid JSON: %v", method, path, err)
			}
		}
		return res.StatusCode, decoded
	}
	wrapBody := map[string]any{"value": "sealed"}
	code, first := request(http.MethodPost, "/v1/sys/wrapping/wrap", "wrap-key", "5m", wrapBody)
	if code != http.StatusOK {
		t.Fatalf("first wrap status = %d", code)
	}
	code, replay := request(http.MethodPost, "/v1/sys/wrapping/wrap", "wrap-key", "5m", wrapBody)
	if code != http.StatusOK || first["wrap_info"].(map[string]any)["token"] != replay["wrap_info"].(map[string]any)["token"] {
		t.Fatalf("wrap replay = %d %v", code, replay)
	}
	if code, _ := request(http.MethodPost, "/v1/sys/wrapping/wrap", "wrap-key", "10m", wrapBody); code != http.StatusConflict {
		t.Fatalf("changed TTL replay status = %d", code)
	}
	wrapper := first["wrap_info"].(map[string]any)["token"]
	code, unwrapped := request(http.MethodPost, "/v1/sys/wrapping/unwrap", "unwrap-key", "", map[string]any{"token": wrapper})
	if code != http.StatusOK || unwrapped["data"].(map[string]any)["value"] != "sealed" {
		t.Fatalf("first unwrap = %d %v", code, unwrapped)
	}
	code, replay = request(http.MethodPost, "/v1/sys/wrapping/unwrap", "unwrap-key", "", map[string]any{"token": wrapper})
	if code != http.StatusOK || replay["data"].(map[string]any)["value"] != "sealed" {
		t.Fatalf("unwrap replay = %d %v", code, replay)
	}
	if code, _ := request(http.MethodPost, "/v1/sys/wrapping/unwrap", "new-unwrap-key", "", map[string]any{"token": wrapper}); code != http.StatusBadRequest {
		t.Fatalf("new unwrap command status = %d", code)
	}
	code, unkeyedFirst := request(http.MethodPost, "/v1/sys/wrapping/wrap", "", "", wrapBody)
	if code != http.StatusOK {
		t.Fatalf("first unkeyed wrap status = %d", code)
	}
	code, unkeyedSecond := request(http.MethodPost, "/v1/sys/wrapping/wrap", "", "", wrapBody)
	if code != http.StatusOK || unkeyedFirst["wrap_info"].(map[string]any)["token"] == unkeyedSecond["wrap_info"].(map[string]any)["token"] {
		t.Fatalf("distinct unkeyed wraps = %d %v", code, unkeyedSecond)
	}
	if code, _ := request(http.MethodPut, "/v1/cubbyhole/replay-note", "write-key", "", map[string]any{"value": "first"}); code != http.StatusNoContent {
		t.Fatalf("first cubbyhole write status = %d", code)
	}
	if code, _ := request(http.MethodPut, "/v1/cubbyhole/replay-note", "write-key", "", map[string]any{"value": "first"}); code != http.StatusNoContent {
		t.Fatalf("cubbyhole write replay status = %d", code)
	}
	if code, _ := request(http.MethodPut, "/v1/cubbyhole/replay-note", "write-key", "", map[string]any{"value": "changed"}); code != http.StatusConflict {
		t.Fatalf("changed cubbyhole write replay status = %d", code)
	}
	if code, _ := request(http.MethodDelete, "/v1/cubbyhole/replay-note", "delete-key", "", nil); code != http.StatusNoContent {
		t.Fatalf("first cubbyhole delete status = %d", code)
	}
	if code, _ := request(http.MethodDelete, "/v1/cubbyhole/replay-note", "delete-key", "", nil); code != http.StatusNoContent {
		t.Fatalf("cubbyhole delete replay status = %d", code)
	}
	head, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	if err := h.log.ReplayTenantTypesThrough(t.Context(), h.tenant, 1, head,
		[]string{"secret.access"}, func(event events.Event) error {
			var payload struct {
				Principal string `json:"principal"`
				Action    string `json:"action"`
			}
			if err := json.Unmarshal(event.Data, &payload); err != nil {
				return err
			}
			if payload.Principal != "secrets-test" {
				t.Fatalf("scratch audit principal = %q", payload.Principal)
			}
			actions[payload.Action]++
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	if actions["wrap"] != 3 || actions["unwrap"] != 1 || actions["write"] != 1 || actions["delete"] != 1 {
		t.Fatalf("scratch audit actions = %v", actions)
	}
}

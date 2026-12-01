// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"fmt"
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
		[]string{"secret.shared", "secret.share.viewed"}, func(event events.Event) error {
			auditCounts[event.Type]++
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	if auditCounts["secret.shared"] != 1 || auditCounts["secret.share.viewed"] != 1 {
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

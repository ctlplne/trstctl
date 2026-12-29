// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
)

// Single-operator mode and zero-trust approval mode (the tenant's own approver
// key pinned in the signer) are opposite stances on who approves. A tenant in
// the second cannot turn on the first, and a tenant that already had it on
// gets no standing from it once the approver is pinned.
func TestServedSingleOperatorRefusedInZeroTrustApprovalMode(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "alice@customer.test", []string{"*"})
	dir := t.TempDir()
	h.store.SetTenantApprovalPinnedProbe(tenantApprovalPinnedProbe(dir))
	t.Cleanup(func() { h.store.SetTenantApprovalPinnedProbe(nil) })

	type view struct {
		Enabled           bool `json:"enabled"`
		Available         bool `json:"available"`
		ZeroTrustApproval bool `json:"zero_trust_approval"`
	}
	get := func() view {
		t.Helper()
		code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/tenant/single-operator", admin, "", nil)
		var v view
		if code != http.StatusOK || json.Unmarshal(body, &v) != nil {
			t.Fatalf("GET single-operator = HTTP %d %s", code, body)
		}
		return v
	}
	if v := get(); !v.Available || v.ZeroTrustApproval {
		t.Fatalf("before an approver is pinned: %+v", v)
	}

	// Turn it on first (no approver pinned yet), then pin the tenant's approver.
	if code, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/tenant/single-operator", admin, "so-on", map[string]any{"enabled": true}); code != http.StatusOK {
		t.Fatalf("enable = HTTP %d %s", code, body)
	}
	standing, err := h.store.SingleOperatorStanding(t.Context(), h.tenant, "alice@customer.test", authz.ApprovalCertificates)
	if err != nil || !standing {
		t.Fatalf("standing before the pin = %v %v, want true", standing, err)
	}
	if err := os.WriteFile(filepath.Join(dir, h.tenant+".pem"), []byte("approver"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Decision time: the setting is still on, but gives no standing.
	standing, err = h.store.SingleOperatorStanding(t.Context(), h.tenant, "alice@customer.test", authz.ApprovalCertificates)
	if err != nil || standing {
		t.Fatalf("standing in zero-trust approval mode = %v %v, want false", standing, err)
	}
	if v := get(); v.Available || !v.ZeroTrustApproval {
		t.Fatalf("view in zero-trust approval mode: %+v, want unavailable and flagged", v)
	}

	// Turning it on is refused with a clear 409; turning it off still works.
	code, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/tenant/single-operator", admin, "so-on-2", map[string]any{"enabled": true})
	if code != http.StatusConflict || !strings.Contains(string(body), "zero-trust approval mode") {
		t.Fatalf("enable in zero-trust approval mode = HTTP %d %s, want 409", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/tenant/single-operator", admin, "so-off", map[string]any{"enabled": false}); code != http.StatusOK {
		t.Fatalf("disable in zero-trust approval mode = HTTP %d %s, want 200", code, body)
	}

	// Another tenant is unaffected.
	other := "11111111-1111-4111-8111-111111111111"
	if h.store.TenantApprovalPinned(other) {
		t.Fatal("a tenant with no pinned approver reads as zero-trust")
	}
}

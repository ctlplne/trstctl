// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// The tenant's provider permissions through the real HTTP surface. The
// licensed Provider service reads them through EffectiveProviderPermissions,
// the same resolution the GET answers from; enforcement at the provider's
// authorize chokepoint is proven in ee/provider (TestCustomerPermissionsEnforcedFromTheReadModel),
// because core tests may not import ee.
func TestServedTenantProviderPermissions(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "*")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "reader@customer.test", "access:read")

	type view struct {
		Configured bool              `json:"configured"`
		Claimed    bool              `json:"claimed"`
		Operations map[string]string `json:"operations"`
		SetBy      string            `json:"set_by"`
		Guidance   string            `json:"guidance"`
	}
	get := func(token string) view {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/tenant/provider-permissions", token, nil)
		if status != http.StatusOK {
			t.Fatalf("GET = %d %s", status, body)
		}
		var v view
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		return v
	}

	// Unclaimed: no member yet, so every class allows.
	v := get(reader)
	if v.Claimed || v.Configured || len(v.Operations) != 8 || !strings.Contains(v.Guidance, "The provider may act while it is still setting this tenant up") {
		t.Fatalf("unclaimed view = %+v", v)
	}
	for class, mode := range v.Operations {
		if mode != "allow" {
			t.Fatalf("unclaimed %s = %s, want allow", class, mode)
		}
	}

	// The first member claims the tenant: the defaults move.
	now := time.Now().UTC().Truncate(time.Second)
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyTenantMemberUpsertedTx(t.Context(), tx, store.TenantMember{TenantID: h.tenant, Subject: "alice@customer.test",
			Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	v = get(reader)
	want := map[string]string{"read": "allow", "configure": "allow", "brand": "allow", "suspend": "allow",
		"export": "refuse", "enroll": "refuse", "offboard": "refuse", "release": "refuse"}
	if !v.Claimed {
		t.Fatal("tenant with a member reads as unclaimed")
	}
	for class, mode := range want {
		if v.Operations[class] != mode {
			t.Fatalf("claimed default %s = %s, want %s", class, v.Operations[class], mode)
		}
	}

	// Only an administrator may change them, and bad input is a 400.
	if status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/tenant/provider-permissions", reader, "pp-reader", map[string]any{"operations": map[string]string{"offboard": "allow"}}); status != http.StatusForbidden {
		t.Fatalf("PUT with access:read = %d %s, want 403", status, body)
	}
	for i, bad := range []map[string]string{{"nope": "allow"}, {"read": "maybe"}, {}} {
		if status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/tenant/provider-permissions", admin, "pp-bad-"+string(rune('a'+i)), map[string]any{"operations": bad}); status != http.StatusBadRequest {
			t.Fatalf("PUT %v = %d %s, want 400", bad, status, body)
		}
	}

	// Partial set: offboard allowed, read refused; the rest keep their value.
	status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/tenant/provider-permissions", admin, "pp-set",
		map[string]any{"operations": map[string]string{"offboard": "allow", "read": "refuse"}})
	if status != http.StatusOK {
		t.Fatalf("PUT = %d %s", status, body)
	}
	v = get(reader)
	if !v.Configured || v.SetBy != "alice@customer.test" || v.Operations["offboard"] != "allow" ||
		v.Operations["read"] != "refuse" || v.Operations["export"] != "refuse" || v.Operations["suspend"] != "allow" {
		t.Fatalf("view after PUT = %+v", v)
	}
	if !h.hasEvent(t, "tenant.provider_permissions.set") {
		t.Fatal("the change left no tenant.provider_permissions.set event in the tenant's history")
	}

	// The provider-side resolution is the one the API answered from.
	eff, claimed, err := h.store.EffectiveProviderPermissions(t.Context(), h.tenant)
	if err != nil || !claimed || eff["offboard"] != "allow" || eff["read"] != "refuse" {
		t.Fatalf("EffectiveProviderPermissions = %v %v %v", eff, claimed, err)
	}
}

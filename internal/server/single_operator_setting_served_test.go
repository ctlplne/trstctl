// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The tenant's single-operator setting: off until an administrator turns it on,
// readable with access:read, changeable only by the administrator, recorded as
// an event in the tenant's own history, and refused under regulated governance.
func TestServedSingleOperatorSetting(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "*")
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "bob@customer.test", "access:read", "access:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "reader@customer.test", "access:read")
	const path = "/api/v1/tenant/single-operator"

	status, body := secretsReq(t, h, http.MethodGet, path, reader, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"configured":false`) || !strings.Contains(string(body), `"enabled":false`) ||
		!strings.Contains(string(body), `"available":true`) || !strings.Contains(string(body), "It is not available under regulated governance.") {
		t.Fatalf("setting before any change = %d %s, want unconfigured, disabled and available", status, body)
	}

	// Only the administrator changes it: access:write is not enough.
	if status, body := secretsReqKey(t, h, http.MethodPut, path, operator, "so-operator", map[string]any{"enabled": true}); status != http.StatusForbidden {
		t.Fatalf("change with access:write = %d %s, want 403", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPut, path, reader, "so-reader", map[string]any{"enabled": true}); status != http.StatusForbidden {
		t.Fatalf("change with access:read = %d %s, want 403", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPut, path, admin, "so-missing", map[string]any{}); status != http.StatusBadRequest {
		t.Fatalf("change without enabled = %d %s, want 400", status, body)
	}
	if h.hasEvent(t, "tenant.single_operator.set") {
		t.Fatal("a refused change left a tenant.single_operator.set event")
	}

	status, body = secretsReqKey(t, h, http.MethodPut, path, admin, "so-on", map[string]any{"enabled": true})
	if status != http.StatusOK || !strings.Contains(string(body), `"enabled":true`) || !strings.Contains(string(body), `"configured":true`) || !strings.Contains(string(body), "alice@customer.test") {
		t.Fatalf("enable = %d %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, path, reader, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"enabled":true`) || !strings.Contains(string(body), `"set_by":"alice@customer.test"`) || strings.Contains(string(body), `"set_at":""`) {
		t.Fatalf("read after enable = %d %s", status, body)
	}
	if !h.hasEvent(t, "tenant.single_operator.set") {
		t.Fatal("the change left no tenant.single_operator.set event in the tenant's history")
	}

	status, body = secretsReqKey(t, h, http.MethodPut, path, admin, "so-off", map[string]any{"enabled": false})
	if status != http.StatusOK || !strings.Contains(string(body), `"enabled":false`) || !strings.Contains(string(body), `"configured":true`) {
		t.Fatalf("disable = %d %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, path, admin, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"enabled":false`) || !strings.Contains(string(body), `"configured":true`) {
		t.Fatalf("read after disable = %d %s", status, body)
	}
}

// Under ca.governance_mode regulated the setting cannot be turned on, and the
// read says it is not available; turning it off stays allowed.
func TestServedSingleOperatorSettingRefusedUnderRegulatedGovernance(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.RegulatedGovernance = true })
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "*")
	const path = "/api/v1/tenant/single-operator"

	status, body := secretsReq(t, h, http.MethodGet, path, admin, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"available":false`) {
		t.Fatalf("read under regulated governance = %d %s, want available=false", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPut, path, admin, "so-reg-on", map[string]any{"enabled": true})
	if status != http.StatusConflict || !strings.Contains(string(body), "regulated") {
		t.Fatalf("enable under regulated governance = %d %s, want 409 naming regulated governance", status, body)
	}
	if h.hasEvent(t, "tenant.single_operator.set") {
		t.Fatal("the refused change left a tenant.single_operator.set event")
	}
	if status, body := secretsReqKey(t, h, http.MethodPut, path, admin, "so-reg-off", map[string]any{"enabled": false}); status != http.StatusOK {
		t.Fatalf("disable under regulated governance = %d %s, want 200", status, body)
	}
}

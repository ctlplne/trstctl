// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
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

// A one-person installation that never turned the mode on has nobody who could approve, and
// neither the answer nor the refusal said how to go on. Both do now, and not to a tenant
// that has a second operator.
func TestServedOnlyOperatorHearsAboutSingleOperatorMode(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	alone := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "*")
	spec := map[string]any{"common_name": "Only operator root", "max_path_len": 1, "ttl_seconds": 31536000,
		"extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	approve := func(key string) string {
		t.Helper()
		ceremony := createCACeremony(t, h, alone, "create_root", "", spec, 1, key)
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ca/ceremonies/"+ceremony.ID+"/approvals", alone, key+"-approve", map[string]any{})
		if status != http.StatusConflict {
			t.Fatalf("the opener's ordinary approval = %d %s, want 409", status, body)
		}
		return string(body)
	}
	only := func() bool {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/tenant/single-operator", alone, nil)
		if status != http.StatusOK {
			t.Fatalf("read the setting = %d %s", status, body)
		}
		return strings.Contains(string(body), `"only_operator":true`)
	}
	if refusal := approve("alone"); !only() || !strings.Contains(refusal, "PUT /api/v1/tenant/single-operator") {
		t.Fatalf("the only operator is told %s (only_operator=%t), want how to approve alone", refusal, only())
	}
	if status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/bob@customer.test", alone, "second-operator",
		map[string]any{"roles": []string{"operator"}}); status != http.StatusOK {
		t.Fatalf("add a second operator = %d %s", status, body)
	}
	if refusal := approve("two"); only() || strings.Contains(refusal, "single-operator") {
		t.Fatalf("with a second operator the refusal reads %s (only_operator=%t)", refusal, only())
	}
	// The second operator finds what waits without being sent an ID.
	listed := func(query string) int {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/ca/ceremonies"+query, alone, nil)
		if query == "?status=done" {
			return status
		}
		var list struct {
			Items []struct {
				Status, Opener string
				Threshold      int
			}
		}
		if err := json.Unmarshal(body, &list); err != nil || status != http.StatusOK {
			t.Fatalf("list the ceremonies = %d %s, %v", status, body, err)
		}
		for _, item := range list.Items {
			if item.Status != "pending" || item.Opener != "alice@customer.test" || item.Threshold != 1 {
				t.Fatalf("listed ceremony %+v", item)
			}
		}
		return len(list.Items)
	}
	if listed("?status=pending") != 2 || listed("") != 2 || listed("?status=completed") != 0 || listed("?status=done") != http.StatusBadRequest {
		t.Fatal("the list does not hold exactly the two waiting ceremonies")
	}
}

// A developer who only handles secrets ends the only administrator's standing for stored
// secrets and for nothing else: the answer lists each kind of request, and certificate
// requests are still approved alone.
func TestServedSingleOperatorStandingIsListedPerKindOfRequest(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	alone := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "*")
	const path = "/api/v1/tenant/single-operator"
	if status, body := secretsReqKey(t, h, http.MethodPut, path, alone, "kinds-on", map[string]any{"enabled": true}); status != http.StatusOK {
		t.Fatalf("turn the mode on = %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/dev@customer.test", alone, "kinds-dev",
		map[string]any{"roles": []string{"secrets-developer"}}); status != http.StatusOK {
		t.Fatalf("invite the developer = %d %s", status, body)
	}
	status, body := secretsReq(t, h, http.MethodGet, path, alone, nil)
	var got struct {
		Standing bool `json:"sole_operator_standing"`
		Kinds    []struct {
			Kind   string   `json:"kind"`
			Alone  bool     `json:"may_approve_alone"`
			Others []string `json:"others_who_decide"`
		}
	}
	if err := json.Unmarshal(body, &got); err != nil || status != http.StatusOK {
		t.Fatalf("read the setting = %d %s, %v", status, body, err)
	}
	if len(got.Kinds) == 0 || got.Standing {
		t.Fatalf("answer = %s, want a list of kinds and no standing for the whole", body)
	}
	for _, k := range got.Kinds {
		wantAlone := k.Kind != "secrets"
		if k.Alone != wantAlone || (k.Kind == "secrets") != (len(k.Others) == 1 && k.Others[0] == "dev@customer.test") {
			t.Errorf("kind %s: may_approve_alone=%t others=%v, want alone=%t", k.Kind, k.Alone, k.Others, wantAlone)
		}
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

// C0097: a tenant whose policy history predates the version limits keeps
// working. Forty recorded versions are more than the projection keeps text
// for, so the oldest version's module is withheld from memory; listing still
// answers, activating that withheld version reads its module back from the
// event that recorded it, and authoring a new version is still refused while
// the tenant is over the limit.
func TestServedLegacyPolicyHistoryOverTheLimitStillLoadsAndActivatesC0097(t *testing.T) {
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, nil, func(d *Deps) {
		d.EnablePolicyGate = true
	})
	registerServedTenant(t, h, "Policy legacy history")
	token := seedScopedTokenSubject(t, h.store, h.tenant, "policy-author", "policy:read", "policy:write")
	ctx := context.Background()

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions", token, "c0097-first",
		map[string]any{"kind": "lifecycle", "module": "package trstctl.policy\ndefault allow := true\n"})
	if status != http.StatusCreated {
		t.Fatalf("create first version = %d %s", status, body)
	}
	var first struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &first); err != nil || first.ID == "" {
		t.Fatalf("first version: %v %s", err, body)
	}
	for i := 0; i < 39; i++ {
		payload, err := json.Marshal(map[string]any{
			"id": fmt.Sprintf("legacy-%02d", i), "kind": "lifecycle",
			"module":        fmt.Sprintf("package trstctl.policy\ndefault allow := false\n# legacy %d\n", i),
			"module_sha256": fmt.Sprintf("legacy-digest-%02d", i),
			"package":       "trstctl.policy", "query": "data.trstctl.policy",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.log.Append(ctx, events.Event{ID: uuid.NewString(), TenantID: h.tenant, Type: "policy.version.authored", Data: payload}); err != nil {
			t.Fatalf("seed legacy version %d: %v", i, err)
		}
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/policy/versions", token, nil)
	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 40 {
		t.Fatalf("list over-limit history = %d %s", status, body)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions/"+first.ID+"/activate", token, "c0097-activate",
		map[string]any{"reason": "reactivate the first version"})
	if status != http.StatusOK {
		t.Fatalf("activate withheld version = %d %s", status, body)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions", token, "c0097-over",
		map[string]any{"kind": "lifecycle", "module": "package trstctl.policy\ndefault allow := false\n# new\n"})
	if status != http.StatusConflict {
		t.Fatalf("authoring over the version limit = %d %s", status, body)
	}
}

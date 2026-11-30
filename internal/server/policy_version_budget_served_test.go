// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedPolicyVersionAdmissionAndListStayBounded(t *testing.T) {
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, nil, func(d *Deps) {
		d.EnablePolicyGate = true
	})
	registerServedTenant(t, h, "Policy version limits")
	token := seedScopedTokenSubject(t, h.store, h.tenant, "policy-author", "policy:read", "policy:write")
	module := "package trstctl.policy\ndefault allow := false\n"
	before, err := h.log.LastSequence(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions", token, "too-large",
		map[string]any{"module": module + "#" + strings.Repeat("a", 64<<10)})
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("module limit = %d %s", status, body)
	}
	after, err := h.log.LastSequence(context.Background())
	if err != nil || after != before {
		t.Fatalf("rejected version changed history: before=%d after=%d err=%v", before, after, err)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions", token, "within-limit",
		map[string]any{"module": module})
	if status != http.StatusCreated {
		t.Fatalf("create bounded version = %d %s", status, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ID == "" {
		t.Fatalf("created version id: %v %s", err, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions", token, "duplicate-module",
		map[string]any{"module": module})
	if status != http.StatusConflict {
		t.Fatalf("duplicate module = %d %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/policy/versions", token, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(created.ID)) ||
		bytes.Contains(body, []byte(module)) || bytes.Contains(body, []byte(`"module":`)) {
		t.Fatalf("version list = %d %s", status, body)
	}
}

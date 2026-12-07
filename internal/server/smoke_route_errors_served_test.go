// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
)

// TestServedSmokeFindingsAnswerClientMistakesAsClientErrors replays, on the
// full stack, the calls of the route smoke run that a client's mistake answered
// as a generic 500: an owner that still owns identities, an id that is not a
// UUID, and a record that is not there. Each is now a 4xx problem with a
// precise detail, and nothing from the datastore reaches the client.
func TestServedSmokeFindingsAnswerClientMistakesAsClientErrors(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	op := seedScopedToken(t, h.store, h.tenant,
		"owners:read", "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue",
		"connectors:read", "connectors:write", "issuers:write", "issuers:read", "keys:write", "keys:read",
		"secrets:read", "secrets:write", "revocation:write")

	type problem struct {
		Status int    `json:"status"`
		Detail string `json:"detail"`
		Code   string `json:"code"`
	}
	call := func(method, path string, want int, body any) problem {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, op, "smoke-"+uuid.NewString(), body)
		var p problem
		_ = json.Unmarshal(raw, &p)
		if status != want {
			t.Errorf("%s %s = %d %s; want %d", method, path, status, raw, want)
		}
		for _, leak := range []string{"SQLSTATE", "22P02", "23503", "fkey", "rpc error", "no tenant providers", "constraint"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("%s %s leaks %q: %s", method, path, leak, raw)
			}
		}
		return p
	}

	// An owner that still owns identities.
	status, raw := secretsReq(t, h, http.MethodPost, "/api/v1/owners", op, map[string]any{"kind": "workload", "name": "smoke-owner"})
	var owner struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &owner) != nil {
		t.Fatalf("create owner: %d %s", status, raw)
	}
	status, raw = secretsReq(t, h, http.MethodPost, "/api/v1/identities", op, map[string]any{
		"kind": "x509_certificate", "name": "smoke.example.test", "owner_id": owner.ID,
	})
	var identity struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &identity) != nil {
		t.Fatalf("create identity: %d %s", status, raw)
	}
	if p := call(http.MethodDelete, "/api/v1/owners/"+owner.ID, http.StatusConflict, nil); !strings.Contains(p.Detail, "owns 1 identities") || p.Code != "owner_has_identities" {
		t.Errorf("owner with identities: %+v; want the count and its code", p)
	}

	// A non-UUID target id.
	call(http.MethodGet, "/api/v1/connectors/targets/local-ssh/impact", http.StatusNotFound, nil)
	if p := call(http.MethodPost, "/api/v1/identities/"+identity.ID+"/connector-target", http.StatusBadRequest, map[string]any{"target_id": "local-ssh"}); !strings.Contains(p.Detail, "UUID") {
		t.Errorf("bind with a non-UUID target: %+v", p)
	}
	call(http.MethodPost, "/api/v1/revocation/rogue-certificates/takedown", http.StatusBadRequest,
		map[string]any{"fingerprint": strings.Repeat("a", 64), "target_id": "local-ssh", "reason": "smoke"})

	// Records that are not there: a sentinel the handlers returned unmapped.
	missing := uuid.NewString()
	trust := "/api/v1/workloads/attester-trust-sources/" + missing
	call(http.MethodPut, trust, http.StatusNotFound, map[string]any{"name": "smoke-trust", "method": "aws_iid"})
	call(http.MethodDelete, trust, http.StatusNotFound, nil)
	call(http.MethodPost, trust+"/revoke", http.StatusNotFound, map[string]any{})
	call(http.MethodPost, trust+"/rotate", http.StatusNotFound, map[string]any{})
	call(http.MethodPost, "/api/v1/mdm/scep/policies/"+missing+"/rotate-challenge", http.StatusNotFound, nil)
	call(http.MethodPost, "/api/v1/acme/dns-01/qualification-runs/"+missing+"/retry-cleanup", http.StatusNotFound, nil)

	// Features this deployment has not configured. (The dynamic-secret and
	// tenant key-domain answers need services this harness does not assemble;
	// internal/api covers them against the handlers' own seams.)
	call(http.MethodPost, "/api/v1/integrations/slack/install", http.StatusServiceUnavailable, nil)
	if p := call(http.MethodPost, "/api/v1/managed-keys", http.StatusNotFound, map[string]any{"algorithm": "ECDSA-P256"}); p.Code != "service_not_attached" {
		t.Errorf("managed-key create without the service: %+v; want it to say the service is not attached", p)
	}
}

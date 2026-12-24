// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The history of a secret lists every version with when it was written, by whom and by what,
// without a value, and a recovery names the version it wants as well as a time.
func TestServedSecretHistoryNamesWhenWhoAndWhatAndRecoversByVersion(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	const tenant = "c0670002-0670-4670-8670-00000000c068"
	registerServedTenantID(t, h, tenant, "secret history tenant")
	alice := seedScopedTokenSubject(t, h.store, tenant, "hist-alice", "secrets:read", "secrets:write")
	bob := seedScopedTokenSubject(t, h.store, tenant, "hist-bob", "secrets:read", "secrets:write")
	call := func(tok, method, path string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReq(t, h, method, path, tok, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	const name = "hist/db/password"
	call(alice, http.MethodPost, "/api/v1/secrets/store", map[string]any{"name": name, "value": "first-value"}, http.StatusCreated)
	call(bob, http.MethodPut, "/api/v1/secrets/store/"+name, map[string]any{"value": "second-value"}, http.StatusOK)
	call(alice, http.MethodPost, "/api/v1/secrets/store/recover/"+name, map[string]any{"version": 1}, http.StatusOK)
	call(alice, http.MethodPost, "/api/v1/secrets/store/recover/"+name, map[string]any{"version": 1, "at": "2026-01-01T00:00:00Z"}, http.StatusBadRequest)
	call(alice, http.MethodPost, "/api/v1/secrets/store/recover/"+name, map[string]any{}, http.StatusBadRequest)
	call(alice, http.MethodPost, "/api/v1/secrets/store/recover/"+name, map[string]any{"version": 9}, http.StatusNotFound)

	raw := call(alice, http.MethodGet, "/api/v1/secrets/store/history/"+name, nil, http.StatusOK)
	var history struct {
		Versions []struct {
			Version              int    `json:"version"`
			WrittenAt            string `json:"written_at"`
			WrittenBy            string `json:"written_by"`
			WrittenVia           string `json:"written_via"`
			RecoveredFromVersion int    `json:"recovered_from_version"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(raw, &history); err != nil || len(history.Versions) != 3 {
		t.Fatalf("history = %s (%v)", raw, err)
	}
	for _, value := range []string{"first-value", "second-value"} {
		if strings.Contains(string(raw), value) {
			t.Fatalf("the list carries a value: %s", raw)
		}
	}
	want := []struct {
		version   int
		by, via   string
		recovered int
	}{{3, "hist-alice", "recovery", 1}, {2, "hist-bob", "person", 0}, {1, "hist-alice", "person", 0}}
	for i, w := range want {
		got := history.Versions[i]
		if got.Version != w.version || got.WrittenBy != w.by || got.WrittenVia != w.via || got.RecoveredFromVersion != w.recovered || got.WrittenAt == "" {
			t.Fatalf("version row %d = %+v, want %+v", i, got, w)
		}
	}
	var value struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(call(alice, http.MethodGet, "/api/v1/secrets/store/history/"+name+"?version=3", nil, http.StatusOK), &value); err != nil || value.Value != "first-value" {
		t.Fatalf("version 3 = %+v (%v), want the value of version 1", value, err)
	}
}

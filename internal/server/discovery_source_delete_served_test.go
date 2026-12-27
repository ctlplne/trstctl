// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A thing that two sources find is one row. A source is deleted with a choice about what it
// found, and its name is free again.
func TestServedDeleteDiscoverySourceAndSameObjectOnce(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "nhi:read", "certs:read")
	request := func(method, path, key string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	const fingerprint = "aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44"
	find := func(name string) string {
		t.Helper()
		var source, run struct{ ID string }
		config := map[string]any{"findings": []map[string]any{{"kind": "certificate", "ref": "web@" + name, "provenance": "manual:" + name, "fingerprint": fingerprint}}}
		if err := json.Unmarshal(request(http.MethodPost, "/api/v1/discovery/sources", "source-"+name, map[string]any{"kind": "manual", "name": name, "config": config}, http.StatusCreated), &source); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(request(http.MethodPost, "/api/v1/discovery/runs", "run-"+name, map[string]any{"source_id": source.ID}, http.StatusCreated), &run); err != nil {
			t.Fatal(err)
		}
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		return source.ID
	}
	first, second := find("first"), find("second")
	inventory := func() string {
		return string(request(http.MethodGet, "/api/v1/nhi/inventory?limit=100", "", nil, http.StatusOK))
	}
	if got := inventory(); strings.Count(got, `"fingerprint":"`+fingerprint+`"`) != 1 || !strings.Contains(got, `"also_found"`) {
		t.Fatalf("inventory = %s", got)
	}
	findings := func() string {
		return string(request(http.MethodGet, "/api/v1/discovery/findings?limit=50", "", nil, http.StatusOK))
	}
	request(http.MethodDelete, "/api/v1/discovery/sources/"+first, "no-choice", nil, http.StatusBadRequest)
	request(http.MethodDelete, "/api/v1/discovery/sources/"+first+"?findings=keep", "keep", nil, http.StatusNoContent)
	request(http.MethodGet, "/api/v1/discovery/sources/"+first, "", nil, http.StatusNotFound)
	if got := findings(); !strings.Contains(got, "web@first") || !strings.Contains(got, "source_deleted_at") {
		t.Fatalf("kept findings = %s", got)
	}
	request(http.MethodDelete, "/api/v1/discovery/sources/"+second+"?findings=delete", "gone", nil, http.StatusNoContent)
	if got := findings(); strings.Contains(got, "web@second") {
		t.Fatalf("findings after delete = %s", got)
	}
	if listed := string(request(http.MethodGet, "/api/v1/discovery/sources", "", nil, http.StatusOK)); strings.Contains(listed, first) || strings.Contains(listed, second) {
		t.Fatalf("sources = %s", listed)
	}
	find("first")
}

// A cloud source that would send signed requests in the clear over a network, or to an
// address the guard blocks, is not ready, and says which setting a laboratory needs.
func TestServedCloudSourceThatCannotConnectIsNotReady(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, bindOutboundEnvCredentialRefs("cloud_certificate",
		[]string{"http://192.0.2.10:4566", "https://127.0.0.1:4566"}, "env:TRSTCTL_X_ID", "env:TRSTCTL_X_KEY"))
	token := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	for endpoint, want := range map[string]string{
		"http://192.0.2.10:4566": "must use https",
		"https://127.0.0.1:4566": "private-address guard blocks",
	} {
		status, raw := secretsReq(t, h, http.MethodPost, "/api/v1/discovery/plans/preview", token, map[string]any{
			"name": "cloud", "kind": "cloud_certificate", "config": map[string]any{"providers": []map[string]any{{
				"provider": "aws-acm", "region": "us-east-1", "endpoint": endpoint,
				"access_key_id_ref": "env:TRSTCTL_X_ID", "secret_access_key_ref": "env:TRSTCTL_X_KEY", // #nosec G101 -- names of variables, no credential (CWE-798)
			}}},
		})
		if status != http.StatusOK || !strings.Contains(string(raw), `"ready":false`) || !strings.Contains(string(raw), want) {
			t.Fatalf("%s: preview %d %s", endpoint, status, raw)
		}
	}
}

// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const c0194Credential = "c0194-test-bearer"

// TestC0194ConnectorCLIRefusesPlaintextRemoteOriginAndRedirects: the connector/ssh CLI
// sends its bearer only to an https origin (or loopback http) and never follows a redirect.
func TestC0194ConnectorCLIRefusesPlaintextRemoteOriginAndRedirects(t *testing.T) {
	env := func(url string) func(string) string {
		return func(k string) string {
			return map[string]string{"TRSTCTL_URL": url, "TRSTCTL_TOKEN": c0194Credential, "TRSTCTL_TENANT": "t1"}[k]
		}
	}
	for _, bad := range []string{"http://control.example.com", "https://user:pw@control.example.com", "https://control.example.com/x?y=1", "ftp://control.example.com"} {
		if _, err := connectorCLIConfigFromEnv(env(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization") != ""
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()
	cfg, err := connectorCLIConfigFromEnv(env(redirector.URL))
	if err != nil {
		t.Fatalf("loopback http origin refused: %v", err)
	}
	var out strings.Builder
	_ = connectorCLIRequest(t.Context(), &out, cfg, http.MethodGet, "/api/v1/connectors/targets", nil, false)
	if leaked {
		t.Fatal("the bearer token followed a redirect to another origin")
	}
}

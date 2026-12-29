// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/observ"
)

func TestMetricsRequiresConfiguredScrapeCredential(t *testing.T) {
	token := strings.Repeat("a", 64)
	s := &Server{registry: observ.NewRegistry()}
	request := func(value string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if value != "" {
			r.Header.Set("Authorization", "Bearer "+value)
		}
		w := httptest.NewRecorder()
		s.metricsHandler().ServeHTTP(w, r)
		return w
	}
	if got := request(token).Code; got != http.StatusNotFound {
		t.Fatalf("metrics without configured credential = %d, want 404", got)
	}
	s.metricsTokenDigest = crypto.SHA256Sum([]byte(token))
	if got := request("").Code; got != http.StatusUnauthorized {
		t.Fatalf("metrics without bearer credential = %d, want 401", got)
	}
	if got := request(strings.Repeat("b", 64)).Code; got != http.StatusUnauthorized {
		t.Fatalf("metrics with wrong bearer credential = %d, want 401", got)
	}
	if got := request(token).Code; got != http.StatusOK {
		t.Fatalf("metrics with configured bearer credential = %d, want 200", got)
	}
}

func TestMetricsCredentialFileRequiresFixedHexToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics-token")
	token := strings.Repeat("a", 64)
	for _, value := range []string{"", "\n", "short", strings.Repeat("g", 64), strings.Repeat("A", 64), token + "a", token[:63] + "\n", token + "\n\n", " " + token, token + " \n"} {
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readMetricsTokenDigest(path); err == nil {
			t.Fatalf("invalid metrics credential %q was accepted", value)
		}
		if err := CheckMetricsTokenFile(config.Server{MetricsTokenFile: path}); err == nil || !strings.Contains(err.Error(), "TRSTCTL_METRICS_TOKEN_FILE") || !strings.Contains(err.Error(), "openssl rand -hex 32") {
			t.Fatalf("the early check of %q = %v, want the setting and how to make a token", value, err)
		}
	}
	// One line ending is not part of the token: openssl and every editor write one.
	for _, end := range []string{"", "\n", "\r\n"} {
		if err := os.WriteFile(path, []byte(token+end), 0o600); err != nil {
			t.Fatal(err)
		}
		digest, err := readMetricsTokenDigest(path)
		if err != nil || !crypto.ConstantTimeEqual(digest, crypto.SHA256Sum([]byte(token))) {
			t.Fatalf("a token that ends with %q = %x, %v", end, digest, err)
		}
	}
	if err := CheckMetricsTokenFile(config.Server{}); err != nil {
		t.Fatalf("metrics are off, but the check says %v", err)
	}
	if err := CheckMetricsTokenFile(config.Server{MetricsTokenFile: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("a missing token file passed the check")
	}
}

func TestServedMetricsUseRoutePatternForTenantPaths(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	token := strings.Repeat("a", 64)
	h.srv.metricsTokenDigest = crypto.SHA256Sum([]byte(token))
	path := "/api/v1/secrets/store/finance-credential"
	h.srv.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	unauthorized := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if unauthorized.Code != http.StatusUnauthorized || strings.Contains(unauthorized.Body.String(), "trstctl_http_") {
		t.Fatalf("served metrics without scrape credential returned %d", unauthorized.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("authorized scrape status = %d, want 200", w.Code)
	}
	if strings.Contains(w.Body.String(), "finance-credential") ||
		!strings.Contains(w.Body.String(), `route="/api/"`) {
		t.Fatalf("served request metrics did not use the registered API pattern")
	}
}

// SPDX-License-Identifier: BUSL-1.1

package observ_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/observ"
)

func TestMiddlewareUsesRegisteredRoutePatternForTelemetry(t *testing.T) {
	var logs bytes.Buffer
	registry := observ.NewRegistry()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/secrets/store/{name}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/", http.NotFound)
	middleware := observ.NewMiddleware(observ.Options{
		Logger:   slog.New(slog.NewTextHandler(&logs, nil)),
		Registry: registry,
		RoutePattern: func(r *http.Request) string {
			_, pattern := mux.Handler(r)
			return pattern
		},
	})
	handler := middleware.Handler(mux)
	for _, path := range []string{"/api/v1/secrets/store/finance-key", "/api/v1/secrets/store/ops-key"} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	var metrics bytes.Buffer
	if err := registry.WriteProm(&metrics); err != nil {
		t.Fatal(err)
	}
	if got := metrics.String(); !strings.Contains(got,
		`trstctl_http_requests_total{method="GET",route="/api/v1/secrets/store/{name}",code="204"} 2`) {
		t.Fatalf("registered route metric missing: %s", got)
	}
	for _, material := range []string{"finance-key", "ops-key"} {
		if strings.Contains(metrics.String(), material) || strings.Contains(logs.String(), material) {
			t.Fatalf("request data entered telemetry: %s", material)
		}
	}
}

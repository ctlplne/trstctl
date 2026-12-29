// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/authz"
)

// While the datastore cannot check a credential, an authenticated route
// answers a retryable 503, not a 401 that clients read as a revoked
// credential. A credential that is really unknown still gets 401.
func TestGuardAnswersDatastoreOutageAs503NotUnauthorized(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"connection lost", fmt.Errorf("lookup api token: %w", &pgconn.PgError{Code: "57P01"}), http.StatusServiceUnavailable},
		{"lock timeout", &pgconn.PgError{Code: "55P03"}, http.StatusServiceUnavailable},
		{"unknown token", errors.New("api: unknown api token"), http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil, nil, nil)
			a.principal = func(*http.Request) (authz.Principal, error) { return authz.Principal{}, tc.err }
			req := httptest.NewRequest(http.MethodGet, "/api/v1/identities", nil)
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d %s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			if tc.want == http.StatusServiceUnavailable && (rec.Header().Get("Retry-After") == "" || strings.Contains(rec.Body.String(), "unauthor")) {
				t.Fatalf("503 without Retry-After or naming authentication: %v %s", rec.Header(), rec.Body.String())
			}
		})
	}
}

// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A tenant key-domain route that meets another operation's unresolved restore
// activity answers a retryable 503 that says so, not a generic 500.
func TestTenantKeyDomainUnresolvedActivityIsRetryable(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code string
		want string
	}{
		{"unresolved", store.ErrRestoreActivityUnresolved, "tenant_activity_unresolved", "still being resolved"},
		{"restore", store.ErrRestoreInProgress, "restore_in_progress", "restore is in progress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			New(nil, nil, nil).writeError(rec, mapTenantKeyDomainError(fmt.Errorf("rotate: %w", tc.err)))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d body=%s; want 503", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Retry-After"); got != "5" {
				t.Fatalf("Retry-After = %q; want 5", got)
			}
			body := rec.Body.String()
			if !strings.Contains(body, tc.code) || !strings.Contains(body, tc.want) {
				t.Fatalf("body %s does not name %q and %q", body, tc.code, tc.want)
			}
			if strings.Contains(body, "store:") {
				t.Fatalf("problem leaks internal text: %s", body)
			}
		})
	}
}

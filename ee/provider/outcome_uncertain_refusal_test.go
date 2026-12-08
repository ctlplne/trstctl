// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corestore "trstctl.com/trstctl/internal/store"
)

// An uncertain-outcome blocker is not busy work. It answers 409 with its own
// code, names the blocking row, and carries no Retry-After; real busy work keeps
// its 503 and Retry-After. The erasure path preserves the reason (%w).
func TestUncertainOutcomeRefusalIsNotPresentedAsBusyWork(t *testing.T) {
	uncertain := &corestore.UncertainOutcomeError{OutboxID: 41, Ref: 7, Destination: "external-ca.issue", Status: "pending", Pending: 2, Age: 5 * time.Hour}
	// The offboard path wraps it under ErrMutationPersistence with %w.
	wrapped := fmt.Errorf("%w: complete tenant erasure: %w", ErrMutationPersistence, uncertain)
	for _, err := range []error{uncertain, wrapped} {
		rec := httptest.NewRecorder()
		writeProviderError(rec, err)
		body := rec.Body.String()
		if rec.Code != http.StatusConflict || rec.Header().Get("Retry-After") != "" ||
			!strings.Contains(body, "customer_outcome_uncertain") || !strings.Contains(body, "external-ca.issue") ||
			!strings.Contains(body, "delivery 7") || !strings.Contains(body, "/api/v1/uncertain-deliveries") || strings.Contains(body, "41") || !strings.Contains(body, "5h0m0s") ||
			strings.Contains(body, "retry the same request after it finishes") {
			t.Fatalf("status=%d retry-after=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), body)
		}
	}
	rec := httptest.NewRecorder()
	writeProviderError(rec, corestore.ErrTenantServiceBusy)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("genuinely busy work changed: status=%d retry-after=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if !errors.Is(wrapped, corestore.ErrTenantOutcomeUncertain) {
		t.Fatal("the erasure path flattened the uncertain-outcome reason")
	}
}

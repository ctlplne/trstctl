// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

// TestC0308ACMEEABPolicyBindsRequestBodyToIdempotencyKey proves a reused
// Idempotency-Key with a different body no longer replays the first response.
func TestC0308ACMEEABPolicyBindsRequestBodyToIdempotencyKey(t *testing.T) {
	calls := 0
	policy := func(_ context.Context, _, keyID string, _ ACMEEABPolicyUpdate) (ACMEEABCredential, bool, error) {
		calls++
		return ACMEEABCredential{KeyID: keyID}, true, nil
	}
	handler := New(nil, orchestrator.NewMemoryIdempotency(), nil, WithInsecureHeaderResolver(), WithACMEEAB(nil, nil, policy, nil))
	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/acme/eab-credentials/kid-1/policy", bytes.NewBufferString(body))
		req.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
		req.Header.Set("X-Subject", "operator-a")
		req.Header.Set("X-Roles", "admin")
		req.Header.Set("Idempotency-Key", "c0308-key")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	first := put(`{"max_orders":1}`)
	if first.Code != http.StatusOK {
		t.Fatalf("first policy update = %d: %s", first.Code, first.Body.String())
	}
	second := put(`{"max_orders":50}`)
	if second.Code != http.StatusConflict {
		t.Fatalf("same key, different body = %d, want 409: %s", second.Code, second.Body.String())
	}
	if calls != 1 {
		t.Fatalf("policy updater ran %d times, want 1", calls)
	}
}

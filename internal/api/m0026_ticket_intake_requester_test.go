// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

// TestM0026TicketIntakeRequiresRequesterField proves an intake schedule must
// name the ticket field holding the filer, so the approver check can compare it.
func TestM0026TicketIntakeRequiresRequesterField(t *testing.T) {
	h := New(nil, orchestrator.NewMemoryIdempotency(), nil, WithInsecureHeaderResolver())
	body := `{"system":"servicenow","name":"main","instance_url":"https://tickets.example.test",` +
		`"token_ref":"secret://itsm/token","sn_table":"incident","subject_field":"u_subject",` +
		`"profile_field":"u_profile","interval_seconds":3600,"enabled":true}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/issuance-requests/intake-schedule", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "m0026-1")
	req.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
	req.Header.Set("X-Subject", "admin-a")
	req.Header.Set("X-Roles", "admin")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "requester_field is required") {
		t.Fatalf("status %d body %s", w.Code, w.Body.String())
	}
}

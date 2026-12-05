// SPDX-License-Identifier: BUSL-1.1

package scep_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/protocols/scep"
)

// One source that keeps sending PKIOperation messages that fail is refused
// before the RA key is used again; another source and another tenant are not
// affected (C0153, C0156).
func TestPKIOperationLimitsFailedMessagesPerSourceC0153(t *testing.T) {
	stages := map[string]int{}
	srv := scep.New(scep.Config{RefusalCount: func(stage string) { stages[stage]++ }})
	send := func(tenant, remote string) int {
		req := httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader([]byte("not a pkiMessage")))
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req.WithContext(scep.WithTenant(req.Context(), tenant)))
		return rec.Code
	}
	for i := 0; i < 20; i++ {
		if code := send("tenant-a", "192.0.2.10:4000"); code != http.StatusBadRequest {
			t.Fatalf("failure %d status = %d, want 400", i+1, code)
		}
	}
	if code := send("tenant-a", "192.0.2.10:4001"); code != http.StatusTooManyRequests {
		t.Fatalf("status after 20 failures = %d, want 429", code)
	}
	if stages["message"] != 20 || stages["message_rate"] != 1 {
		t.Fatalf("refusal stages = %v, want 20 message and 1 message_rate", stages)
	}
	if code := send("tenant-a", "192.0.2.11:4000"); code != http.StatusBadRequest {
		t.Fatalf("another source status = %d, want 400", code)
	}
	if code := send("tenant-b", "192.0.2.10:4000"); code != http.StatusBadRequest {
		t.Fatalf("another tenant status = %d, want 400", code)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

// A change whose event lost its fence through every bounded retry recorded
// nothing; the caller is told to retry, never answered with a server error.
func TestEventLogContendedChangeIsRetryable(t *testing.T) {
	a := New(nil, nil, nil)
	rec := httptest.NewRecorder()
	a.writeError(rec, fmt.Errorf("events: append: %w: %w", events.ErrPublish, events.ErrAppendPositionChanged))
	var body struct {
		Status int    `json:"status"`
		Detail string `json:"detail"`
		Code   string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusServiceUnavailable || body.Status != rec.Code || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("contended append response = %d header=%v body=%s; want 503 and Retry-After", rec.Code, rec.Header(), rec.Body.String())
	}
	if body.Code != "event_log_contended" || !strings.Contains(body.Detail, "same Idempotency-Key") {
		t.Fatalf("contended append body = %s", rec.Body.String())
	}
}

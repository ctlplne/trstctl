// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// TestN0099DraftModelErrorIsNotEchoed proves a model endpoint failure never
// reaches the caller with the operator's URL or the upstream body.
func TestN0099DraftModelErrorIsNotEchoed(t *testing.T) {
	cause := errors.New(`Post "https://models.internal.example/v1?key=hunter2": dial tcp 10.0.0.9:443: connection refused`)
	got := draftModelFailure("tenant-a", cause)
	if got.status != http.StatusBadGateway || got.detail != draftModelUnavailable {
		t.Fatalf("draft model failure = %d %q, want 502 with the fixed detail", got.status, got.detail)
	}
	if strings.Contains(got.detail, "models.internal") || strings.Contains(got.detail, "hunter2") {
		t.Fatalf("detail leaks the endpoint: %q", got.detail)
	}
	if !errors.Is(got, cause) {
		t.Fatal("the cause must stay attached for classification")
	}
}

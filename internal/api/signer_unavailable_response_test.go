// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// A request the signer could not take answers a retryable 503 naming the
// signer, not a 500 internal error.
func TestUnreachableSignerAnswers503(t *testing.T) {
	a := New(nil, nil, nil)
	rec := httptest.NewRecorder()
	a.writeError(rec, fmt.Errorf("issue certificate: %w", fmt.Errorf("%w: rpc error: code = Unavailable", crypto.ErrSignerUnavailable)))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), "signer_unavailable") {
		t.Fatalf("status = %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
}

// A change that meets a running restore changed nothing and can be repeated.
func TestARunningRestoreAnswers503(t *testing.T) {
	rec := httptest.NewRecorder()
	New(nil, nil, nil).writeError(rec, fmt.Errorf("record: %w", store.ErrRestoreInProgress))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), "restore_in_progress") {
		t.Fatalf("status = %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
}

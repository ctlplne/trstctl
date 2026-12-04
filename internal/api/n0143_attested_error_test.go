// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestN0143AttestedIssuanceErrorsAreClosed proves wrapped verifier text and
// stack frames never reach the problem detail.
func TestN0143AttestedIssuanceErrorsAreClosed(t *testing.T) {
	const leak = "goroutine 7 [running]:\nruntime/debug.Stack()\n/build/secret/path.go:42"
	for _, base := range []error{ErrAttestedIssuanceInvalid, ErrAttestedIssuanceRejected} {
		rec := httptest.NewRecorder()
		a := &API{}
		if !a.writeAttestedIssuanceError(rec, fmt.Errorf("%w: crypto: parse CMS: %s", base, leak)) {
			t.Fatal("error not handled")
		}
		body := rec.Body.String()
		if strings.Contains(body, "goroutine") || strings.Contains(body, "path.go") || strings.Contains(body, "parse CMS") {
			t.Fatalf("status %d leaked wrapped error text: %s", rec.Code, body)
		}
		if rec.Code != http.StatusUnprocessableEntity && rec.Code != http.StatusForbidden {
			t.Fatalf("unexpected status %d", rec.Code)
		}
	}
}

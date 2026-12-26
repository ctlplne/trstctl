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

func TestCAHierarchyErrorSaysHowManyApprovalsAreMissingAndWhere(t *testing.T) {
	err := fmt.Errorf("%w: %w", ErrCAHierarchyConflict, &store.KeyCeremonyQuorumError{Approvals: 0, Threshold: 1})
	rec := httptest.NewRecorder()
	if !(&API{}).writeCAHierarchyError(rec, err) {
		t.Fatal("quorum error was not written")
	}
	body := rec.Body.String()
	for _, want := range []string{"quorum with 0 of 1 approvals, so 1 more is needed", "tab Lifecycle"} {
		if !strings.Contains(body, want) {
			t.Errorf("body %s does not say %q", body, want)
		}
	}
	if rec.Code != http.StatusConflict || strings.Contains(body, "store:") {
		t.Errorf("status %d body %s", rec.Code, body)
	}
}

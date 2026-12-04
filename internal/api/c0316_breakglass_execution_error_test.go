// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0316BreakglassExecutionErrorsAreRedacted proves an internal failure on
// the break-glass execution routes answers a generic 500 while only known
// domain failures keep a client status with fixed text.
func TestC0316BreakglassExecutionErrorsAreRedacted(t *testing.T) {
	a := New(nil, nil, nil)
	const leak = "ERROR: relation \"key_ceremonies\" does not exist (SQLSTATE 42P01) /run/signer.sock"
	cases := []struct {
		name string
		err  error
		code int
	}{
		{"datastore", fmt.Errorf("lookup: %w", errors.New(leak)), http.StatusInternalServerError},
		{"not pending", fmt.Errorf("%w: %s", store.ErrKeyCeremonyNotPending, leak), http.StatusConflict},
		{"purpose", fmt.Errorf("%w: %s", store.ErrKeyCeremonyPurposeMismatch, leak), http.StatusConflict},
		{"quorum", fmt.Errorf("%w: %s", store.ErrKeyCeremonyQuorumNotMet, leak), http.StatusConflict},
		{"tenant", errors.New("breakglass: " + breakglassTenantMismatchDetail), http.StatusConflict},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		a.writeError(rec, breakglassExecutionError(http.StatusConflict, tc.err))
		if rec.Code != tc.code {
			t.Errorf("%s: status %d, want %d: %s", tc.name, rec.Code, tc.code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "SQLSTATE") || strings.Contains(rec.Body.String(), "signer.sock") {
			t.Errorf("%s: internal text leaked: %s", tc.name, rec.Body.String())
		}
	}
	if err := requireBreakglassCeremonyID("x"); err == nil {
		t.Error("a non-UUID ceremony_id must be refused at the API edge")
	}
	if err := requireBreakglassCeremonyID("11111111-1111-4111-8111-111111111111"); err != nil {
		t.Errorf("UUID ceremony_id refused: %v", err)
	}
}

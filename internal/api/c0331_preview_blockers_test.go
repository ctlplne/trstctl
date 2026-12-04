// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http"
	"testing"
)

// TestC0331PreviewBlockersNeverCarryInternalErrors proves a preview shows a
// client-facing refusal as a blocker and sends every internal error through
// the redacted path.
func TestC0331PreviewBlockersNeverCarryInternalErrors(t *testing.T) {
	internal := errors.New("ERROR: connection refused to 10.1.2.3:5432 (SQLSTATE 08006)")
	if text, ok := fleetPreviewBlocker(internal); ok || text != "" {
		t.Fatalf("an internal error became a fleet blocker: %q", text)
	}
	if text, ok := fleetPreviewBlocker(errStatus(http.StatusConflict, "compromised issuer has no X.509 CA chain")); !ok || text == "" {
		t.Fatal("a 409 refusal must stay a blocker")
	}
	if _, ok := fleetPreviewBlocker(errStatus(http.StatusInternalServerError, "x")); ok {
		t.Fatal("a 5xx must not be a blocker")
	}
	if _, ok := issuerPreviewBlocker(internal); ok {
		t.Fatal("an internal error became an issuance blocker")
	}
	if _, ok := issuerPreviewBlocker(ErrCAHierarchyUnavailable); !ok {
		t.Fatal("an unavailable CA hierarchy must stay a blocker")
	}
	if _, ok := issuerPreviewBlocker(errStatus(http.StatusUnprocessableEntity, "selected private CA is not configured for this tenant")); !ok {
		t.Fatal("a 422 selection refusal must stay a blocker")
	}
}

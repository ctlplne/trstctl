// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestC0228InternalFailuresAnswerGeneric500 proves a datastore or network
// failure with no SQLSTATE still answers a generic 500, while the package's own
// validation text stays a 400.
func TestC0228InternalFailuresAnswerGeneric500(t *testing.T) {
	internal := []error{
		fmt.Errorf("orchestrator: bind durable key: %w", errors.New("store: begin tenant transaction: dial tcp 10.0.0.5:5432: connect: connection refused")),
		fmt.Errorf("store: resolve tenant route: %w", errors.New("tls: handshake failure to db.internal")),
	}
	for _, err := range internal {
		rec := httptest.NewRecorder()
		writeProviderError(rec, err)
		body := rec.Body.String()
		if rec.Code != http.StatusInternalServerError || strings.Contains(body, "10.0.0.5") || strings.Contains(body, "db.internal") {
			t.Errorf("%v: status %d body %s", err, rec.Code, body)
		}
	}
	rec := httptest.NewRecorder()
	writeProviderError(rec, errors.New("provider: name is required"))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "name is required") {
		t.Errorf("validation error: status %d body %s", rec.Code, rec.Body.String())
	}
}

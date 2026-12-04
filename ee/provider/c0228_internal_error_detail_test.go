// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestC0228InternalFailuresAnswerGeneric500 proves a datastore or network
// failure with no SQLSTATE still answers a generic 500, while the package's own
// validation text, marked as operator input, stays a 400.
func TestC0228InternalFailuresAnswerGeneric500(t *testing.T) {
	internal := []error{
		fmt.Errorf("orchestrator: bind durable key: %w", errors.New("store: begin tenant transaction: dial tcp 10.0.0.5:5432: connect: connection refused")),
		fmt.Errorf("store: resolve tenant route: %w", errors.New("tls: handshake failure to db.internal")),
		// A datastore error wrapped under this package's own prefix.
		fmt.Errorf("provider: load customer: %w", errors.New("store: tenant pool db.internal exhausted")),
		fmt.Errorf("provider: list devices: %w", context.Canceled),
		fmt.Errorf("provider: read brand: %w", pgx.ErrNoRows),
		errors.New("insert into db.internal.t violates check constraint"),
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
	writeProviderError(rec, operatorInput(errors.New("provider: name is required")))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "name is required") {
		t.Errorf("validation error: status %d body %s", rec.Code, rec.Body.String())
	}
}

// TestC0228OperatorRefusalsKeepTheirText proves the wider internal-error
// detection leaves this package's plain-language refusals alone.
func TestC0228OperatorRefusalsKeepTheirText(t *testing.T) {
	for _, msg := range []string{
		"max_tenants is not a per-customer quota; the licensed managed-customer band is enforced when provisioning customers",
		`json: unknown field "script"`,
	} {
		rec := httptest.NewRecorder()
		writeProviderError(rec, operatorInput(errors.New(msg)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", msg, rec.Code)
		}
	}
}

// TestC0228UnclassifiedErrorAnswersGeneric500 proves an error that is neither a
// known sentinel nor marked as operator input never shows its text.
func TestC0228UnclassifiedErrorAnswersGeneric500(t *testing.T) {
	for _, err := range []error{
		errors.New("unexpected: pool slot 7 at 10.1.2.3 is wedged"),
		fmt.Errorf("provider: read thing: %w", errors.New("frobnicator misconfigured")),
	} {
		rec := httptest.NewRecorder()
		writeProviderError(rec, err)
		body := rec.Body.String()
		if rec.Code != http.StatusInternalServerError || strings.Contains(body, "10.1.2.3") || strings.Contains(body, "frobnicator") {
			t.Errorf("%v: status %d body %s", err, rec.Code, body)
		}
	}
}

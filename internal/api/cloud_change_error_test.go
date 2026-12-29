// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"trstctl.com/trstctl/internal/store"
)

func TestCloudChangeFailureClassification(t *testing.T) {
	const internal = "private database detail"
	failure := fmt.Errorf("staged projection: %w", &pgconn.PgError{Message: internal, Code: "P0001"})
	for _, tc := range []struct {
		name     string
		proposal bool
		err      error
		want     int
	}{
		{"invalid proposal", true, errors.New("choose a captured key"), http.StatusUnprocessableEntity},
		{"refused approval", false, store.ErrApprovalNotReady, http.StatusPreconditionRequired},
		{"conflicting intent", false, store.ErrIdempotencyConflict, http.StatusConflict},
		{"other actor", false, store.ErrAccessChangeActorUnauthorized, http.StatusForbidden},
		{"proposal SQL", true, failure, http.StatusInternalServerError},
		{"execution SQL", false, failure, http.StatusInternalServerError},
		{"execution internal", false, errors.New(internal), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := classifyCloudChangeError(tc.err, tc.proposal)
			if !errors.Is(err, tc.err) {
				t.Fatal("lost underlying cause")
			}
			w := httptest.NewRecorder()
			new(API).writeError(w, err)
			if w.Code != tc.want || strings.Contains(w.Body.String(), internal) {
				t.Fatalf("unsafe response or unexpected status, got %d want %d", w.Code, tc.want)
			}
		})
	}
}

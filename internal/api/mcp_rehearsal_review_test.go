// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestMCPRehearsalRechecksTheExecutionSnapshot(t *testing.T) {
	const tenant = "review-tenant"
	const mode = "mocked_rehearsal"
	row := store.RehearsalScenario{ID: "scenario", Revision: 3}
	approved := reviewedRehearsal{tenant: tenant, id: row.ID, mode: mode, revision: row.Revision}
	ctx := context.WithValue(t.Context(), reviewedRehearsalKey{}, approved)
	if err := checkReviewedRehearsal(ctx, tenant, mode, row); err != nil {
		t.Fatal(err)
	}
	// Force a change between the review read and the execution read.
	newer := row
	newer.Revision++
	if err := checkReviewedRehearsal(t.Context(), tenant, mode, newer); err != nil {
		t.Fatalf("direct call: %v", err)
	}
	other := row
	other.ID = "another"
	for _, tc := range []struct {
		name, tenant, mode string
		row                store.RehearsalScenario
	}{
		{"revision", tenant, mode, newer}, {"id", tenant, mode, other}, {"mode", tenant, "sandbox_execution", row}, {"tenant", "different", mode, row},
	} {
		var problem *apiError
		if err := checkReviewedRehearsal(ctx, tc.tenant, tc.mode, tc.row); !errors.As(err, &problem) || problem.status != http.StatusConflict {
			t.Errorf("changed %s after approval: got %v, want conflict", tc.name, err)
		}
	}
}

func TestMCPRehearsalRejectsUnknownModeBeforeReview(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	for _, body := range []string{`{}`, `{"mode":"unreviewed-sensitive-value"}`, `{"mode":false}`} {
		var intent orchestrator.OperationApprovalIntent
		_, err := (&API{}).bindRehearsalReview(t.Context(), req, []byte(body), "tenant", &intent)
		var problem *apiError
		if !errors.As(err, &problem) || problem.status != http.StatusBadRequest || intent.ResourceName != "" || intent.TargetVersion != 0 {
			t.Errorf("invalid rehearsal mode reached review: %v", err)
		}
	}
}

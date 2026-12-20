// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/rehearsal"
	"trstctl.com/trstctl/internal/store"
)

// Only reviewMCPMutation can bind this value. A client-supplied header
// cannot select which revision is authorized.
type reviewedRehearsalKey struct{}
type reviewedRehearsal struct {
	tenant, id, mode string
	revision         int64
}

// The path and body identify a scenario and a mode, but the content of
// the saved scenario can change without either value changing. Resolve the
// revision inside the receipt callback so a completed retry is still a replay.
func (a *API) bindRehearsalReview(ctx context.Context, r *http.Request, body []byte, tenant string, intent *orchestrator.OperationApprovalIntent) (context.Context, error) {
	var req rehearsalRunRequest
	review := r.WithContext(ctx)
	review.Body = io.NopCloser(bytes.NewReader(body))
	if decodeJSON(review, &req) != nil || !rehearsalModes[rehearsal.Mode(req.Mode)] {
		return ctx, errStatus(http.StatusBadRequest, "Choose a supported rehearsal mode before requesting approval.")
	}
	if a.store == nil {
		return ctx, errStatus(http.StatusServiceUnavailable, "The rehearsal store is unavailable.")
	}
	row, err := a.store.GetRehearsalScenario(ctx, tenant, r.PathValue("id"))
	if errors.Is(err, store.ErrRehearsalNotFound) {
		return ctx, errStatus(http.StatusNotFound, "no such scenario")
	}
	if err != nil {
		return ctx, err
	}
	if row.Revision < 1 {
		return ctx, errStatus(http.StatusConflict, "The saved rehearsal has no valid revision.")
	}
	// Only the allowlisted mode and the stored positive revision enter the
	// approval. Never copy a data set, its references, or operator-entered names.
	intent.TargetVersion = uint64(row.Revision)
	intent.ResourceName += " · mode " + req.Mode + " · revision " + strconv.FormatInt(row.Revision, 10)
	return context.WithValue(ctx, reviewedRehearsalKey{}, reviewedRehearsal{tenant: tenant, id: row.ID, mode: req.Mode, revision: row.Revision}), nil
}

// Check the exact snapshot passed into the run. A concurrent edit after
// this read cannot change that snapshot. Direct API calls carry no marker.
func checkReviewedRehearsal(ctx context.Context, tenant, mode string, row store.RehearsalScenario) error {
	approved, ok := ctx.Value(reviewedRehearsalKey{}).(reviewedRehearsal)
	if ok && (approved.tenant != tenant || approved.id != row.ID || approved.mode != mode || approved.revision != row.Revision) {
		return errStatus(http.StatusConflict, "The rehearsal changed after approval. Review the current revision before starting a new run.")
	}
	return nil
}

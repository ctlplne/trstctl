// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ReviewApplicationBackends records the scope of a live comparison. It never
// changes a delivery route, contacts a destination or schedules a deployment.
func (o *Orchestrator) ReviewApplicationBackends(ctx context.Context, tenantID, identityID, previous string, refs []store.BackendRevision) (store.ApplicationBackendReview, error) {
	var review store.ApplicationBackendReview
	err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		identity, _, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, identityID, true)
		if err != nil {
			return err
		}
		if identity.Kind != store.KindX509Certificate && string(identity.Kind) != "x509" {
			return store.ErrBackendReviewConflict
		}
		if err := o.store.CheckBackendReviewTx(ctx, tx, tenantID, identityID, previous, refs); err != nil {
			return err
		}
		data, err := json.Marshal(projections.ApplicationBackendsReviewed{IdentityID: identityID, PreviousReviewID: previous, Backends: refs})
		if err != nil {
			return err
		}
		event, err := o.log.Append(ctx, events.Event{TenantID: tenantID, Type: projections.EventApplicationBackendsReviewed, Data: data})
		if err != nil {
			return err
		}
		review = store.ApplicationBackendReview{ReviewID: event.ID, ReviewedAt: event.Time, Backends: refs}
		return o.proj.ApplyTx(ctx, tx, event)
	})
	return review, err
}

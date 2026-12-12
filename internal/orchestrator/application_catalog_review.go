// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var ErrCatalogUnavailable = errors.New("review requires a complete current service catalog for this tenant")

// ReviewApplicationCatalog pins the expected membership. It grants no
// deployment authority and never orders, moves, or retires a certificate.
func (o *Orchestrator) ReviewApplicationCatalog(ctx context.Context, tenantID string, in projections.ApplicationCatalogReviewed) (store.ApplicationCatalogReview, error) {
	var review store.ApplicationCatalogReview
	c := in.Catalog
	actor, ok := events.ActorFromContext(ctx)
	if !ok || actor.Subject == "" || !in.ValidFor(tenantID) {
		return review, ErrCatalogUnavailable
	}
	data, err := json.Marshal(in)
	if err != nil {
		return review, err
	}
	if len(data) > events.MaxEventDataBytes {
		return review, events.ErrEventPayloadTooLarge
	}
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.CheckApplicationCatalogTx(ctx, tx, tenantID, c.ApplicationID, in.PreviousReviewID, c.Source, c.Revision, c.ObservedAt); err != nil {
			return err
		}
		now := time.Now().UTC()
		if now.Before(c.ObservedAt) || !now.Before(c.ValidUntil) {
			return ErrCatalogUnavailable
		}
		event, err := o.log.Append(ctx, events.Event{TenantID: tenantID, Type: projections.EventApplicationCatalogReviewed, Data: data, Time: now})
		if err != nil {
			return err
		}
		if err := o.proj.ApplyTx(ctx, tx, event); err != nil {
			return err
		}
		review = in.Receipt(event)
		return nil
	})
	return review, err
}

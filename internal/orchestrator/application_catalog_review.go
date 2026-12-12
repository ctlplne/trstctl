// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var ErrTicketConflict = errors.New("ticket report is older than the active report or contradicts its revision. Refresh the ticket and compare the service list again")

var ErrCatalogUnavailable = errors.New("review requires a complete current service catalog for this tenant")

// ReviewApplicationCatalog pins the expected membership. It grants no
// deployment authority and never orders, moves, or retires a certificate.
func (o *Orchestrator) ReviewApplicationCatalog(ctx context.Context, tenantID string, in projections.ApplicationCatalogReviewed) (store.ApplicationCatalogReview, error) {
	if in.TicketOperation != "" {
		return store.ApplicationCatalogReview{}, ErrCatalogUnavailable
	}
	return o.reviewApplicationCatalog(ctx, tenantID, in, "")
}

func (o *Orchestrator) reviewApplicationCatalog(ctx context.Context, tenantID string, in projections.ApplicationCatalogReviewed, eventID string) (store.ApplicationCatalogReview, error) {
	var review store.ApplicationCatalogReview
	c := in.Catalog
	actor, ok := events.ActorFromContext(ctx)
	if (eventID == "" && (!ok || actor.Subject == "")) || !in.ValidFor(tenantID) {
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
		head, err := o.store.CheckApplicationCatalogTx(ctx, tx, tenantID, c.ApplicationID, in.PreviousReviewID, c.Source, c.Revision, c.ObservedAt)
		if err != nil {
			return err
		}
		// Compare under the same application lock used to select the active
		// review. Reject conflicts before the event becomes durable.
		if len(head) > 0 {
			var previous cbom.ApplicationCatalog
			if err := json.Unmarshal(head, &previous); err != nil {
				return err
			}
			if !c.TicketsFollow(previous) {
				return ErrTicketConflict
			}
		}
		now := time.Now().UTC()
		for _, s := range c.Services {
			if p := s.Change; p != nil && p.Report != nil && p.Report.ReportedAt.After(now) {
				return ErrCatalogUnavailable
			}
		}
		if now.Before(c.ObservedAt) || !now.Before(c.ValidUntil) {
			return ErrCatalogUnavailable
		}
		event, err := o.log.Append(ctx, events.Event{ID: eventID, TenantID: tenantID, Type: projections.EventApplicationCatalogReviewed, Data: data, Time: now})
		if err != nil {
			return err
		}
		if eventID != "" && (event.ID != eventID || event.TenantID != tenantID || event.Type != projections.EventApplicationCatalogReviewed || !bytes.Equal(event.Data, data)) {
			return store.ErrIdempotencyConflict
		}
		if err := o.proj.ApplyTx(ctx, tx, event); err != nil {
			return err
		}
		review = in.Receipt(event)
		return nil
	})
	return review, err
}

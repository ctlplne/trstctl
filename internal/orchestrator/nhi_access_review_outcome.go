// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// RecordNHIReviewRevocation records what trstctl did about a revoke decision
// (Q1): requested the credential's own revoke, left it to an operator, or
// failed with the reason.
func (o *Orchestrator) RecordNHIReviewRevocation(ctx context.Context, tenantID, campaignID, itemID, status, detail string) error {
	return o.recordNHIReviewOutcome(ctx, tenantID, campaignID, itemID, status, detail, "")
}

// RecordObservedNHIReviewRevocation records both audit events when the worker
// has already read the credential back as revoked. They retain their source
// order and share command admission. The requested outcome commits before
// closure, so a failed close can resume from that recorded outcome.
func (o *Orchestrator) RecordObservedNHIReviewRevocation(ctx context.Context, tenantID, campaignID, itemID, detail, evidence string) error {
	if evidence == "" {
		return errors.New("orchestrator: observed review revocation requires closing evidence")
	}
	return o.recordNHIReviewOutcome(ctx, tenantID, campaignID, itemID, store.NHIReviewRevocationRequested, detail, evidence)
}

func (o *Orchestrator) recordNHIReviewOutcome(ctx context.Context, tenantID, campaignID, itemID, status, detail, evidence string) error {
	record := func(ctx context.Context, tx pgx.Tx) error {
		return o.appendNHIReviewOutcomeTx(ctx, tx, tenantID, projections.EventNHIAccessReviewItemRevocationRecorded,
			projections.NHIAccessReviewItemRevocationRecorded{CampaignID: campaignID, ItemID: itemID, Status: status, Detail: trimBounded(detail, 500)})
	}
	if evidence == "" {
		return o.withTenantCommand(ctx, tenantID, record)
	}
	return o.withTenantCommand(ctx, tenantID, record, func(ctx context.Context, tx pgx.Tx) error {
		return o.closeNHIReviewItemTx(ctx, tx, tenantID, campaignID, itemID, evidence)
	})
}

// CloseNHIReviewItem closes a revoke decision on the evidence that the reviewed
// credential is revoked.
func (o *Orchestrator) CloseNHIReviewItem(ctx context.Context, tenantID, campaignID, itemID, evidence string) error {
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return o.closeNHIReviewItemTx(ctx, tx, tenantID, campaignID, itemID, evidence)
	})
}

func (o *Orchestrator) closeNHIReviewItemTx(ctx context.Context, tx pgx.Tx, tenantID, campaignID, itemID, evidence string) error {
	return o.appendNHIReviewOutcomeTx(ctx, tx, tenantID, projections.EventNHIAccessReviewItemClosed,
		projections.NHIAccessReviewItemClosed{CampaignID: campaignID, ItemID: itemID, Evidence: trimBounded(evidence, 500)})
}

func (o *Orchestrator) appendNHIReviewOutcomeTx(ctx context.Context, tx pgx.Tx, tenantID, eventType string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ev, err := o.log.Append(ctx, events.Event{Type: eventType, TenantID: tenantID, Data: data})
	if err != nil {
		return err
	}
	return o.proj.ApplyTx(ctx, tx, ev)
}

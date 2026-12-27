// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Scoped secret sync (A237): each change is one event.

// DefineSecretScopedSync records a scoped sync definition.
func (o *Orchestrator) DefineSecretScopedSync(ctx context.Context, tenantID string, defined projections.SecretScopedSyncDefined) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretScopedSyncDefined, defined)
}

// RemoveSecretScopedSync records that a definition is gone; the destination
// keys it wrote stay where they are.
// ReplaceSecretScopedSync records a definition replaced in place (A237-L3).
func (o *Orchestrator) ReplaceSecretScopedSync(ctx context.Context, tenantID string, replaced projections.SecretScopedSyncReplaced) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretScopedSyncReplaced, replaced)
}

func (o *Orchestrator) RemoveSecretScopedSync(ctx context.Context, tenantID string, removed projections.SecretScopedSyncRemoved) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretScopedSyncRemoved, removed)
}

// SetSecretScopedSyncMode switches a definition between manual and auto.
func (o *Orchestrator) SetSecretScopedSyncMode(ctx context.Context, tenantID string, set projections.SecretScopedSyncModeSet) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretScopedSyncModeSet, set)
}

// RecordSecretScopedSyncReconciled records what the reconciler did.
func (o *Orchestrator) RecordSecretScopedSyncReconciled(ctx context.Context, tenantID string, reconciled projections.SecretScopedSyncReconciled) error {
	return o.emitSecretProjectEvent(ctx, tenantID, projections.EventSecretScopedSyncReconciled, reconciled)
}

// ReportSecretDelivery records a consumer's delivery report (A238).
func (o *Orchestrator) ReportSecretDelivery(ctx context.Context, tenantID string, reported projections.SecretDeliveryReported, writer bool) error {
	reported.KeepFirstReporter = true
	data, err := json.Marshal(reported)
	if err != nil {
		return err
	}
	names := make([]string, len(reported.Items))
	for i, item := range reported.Items {
		names[i] = item.Name
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.LockSecretDeliveryLabelTx(ctx, tx, tenantID, reported.Consumer); err != nil {
			return err
		}
		if err := o.store.CheckSecretDeliveryClaimTx(ctx, tx, tenantID, reported.Consumer, reported.ReportedBy, names, writer); err != nil {
			return err
		}
		var stored events.Event
		return o.emitPreparedTx(ctx, tx, events.Event{TenantID: tenantID, Type: projections.EventSecretDeliveryReported, Data: data}, false, &stored)
	})
}

// RecordSecretScopedSyncApplied records an applied plan under its stable event
// ID, so a retried apply finds the plan it already fixed instead of making a
// new one. A different payload under the same ID is an idempotency conflict.
func (o *Orchestrator) RecordSecretScopedSyncApplied(ctx context.Context, tenantID, eventID string, applied projections.SecretScopedSyncApplied) (projections.SecretScopedSyncApplied, error) {
	data, err := json.Marshal(applied)
	if err != nil {
		return applied, err
	}
	ev, err := o.emitPrepared(ctx, events.Event{ID: eventID, Type: projections.EventSecretScopedSyncApplied, TenantID: tenantID, Data: data})
	if err != nil {
		return applied, err
	}
	if ev.ID != eventID || ev.Type != projections.EventSecretScopedSyncApplied || ev.TenantID != tenantID || !bytes.Equal(ev.Data, data) {
		return applied, fmt.Errorf("%w: a different scoped sync apply holds this plan's event", store.ErrIdempotencyConflict)
	}
	return applied, nil
}

// RequestSecretCopyRemoval records, under a stable event ID, that one copy at a target is
// to be deleted; its projection queues the delete.
func (o *Orchestrator) RequestSecretCopyRemoval(ctx context.Context, tenantID, eventID string, requested projections.SecretCopyRemovalRequested) error {
	data, err := json.Marshal(requested)
	if err != nil {
		return err
	}
	_, err = o.emitPrepared(ctx, events.Event{ID: eventID, Type: projections.EventSecretCopyRemovalRequested, TenantID: tenantID, Data: data})
	return err
}

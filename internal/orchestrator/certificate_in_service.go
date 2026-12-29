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

// RecordRestoredByRollback records which certificates are in service after a completed
// rollback that took a replacement back. Recording it again changes nothing, so whoever
// settles the rollback calls it again: the report of the restore until it is accepted, and
// for a replacement the sweep that ends it.
func (o *Orchestrator) RecordRestoredByRollback(ctx context.Context, tenantID, identityID, target, restored string) error {
	return o.recordInService(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) (store.CertificatesInService, error) {
		return o.store.CertificatesRestoredByRollbackTx(ctx, tx, tenantID, identityID, target, restored)
	})
}

// recordRestoredByRedelivery records that a certificate that a rollback had taken back is
// installed again.
func (o *Orchestrator) recordRestoredByRedelivery(ctx context.Context, tenantID, identityID, delivered string) error {
	return o.recordInService(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) (store.CertificatesInService, error) {
		return o.store.CertificatesRestoredByRedeliveryTx(ctx, tx, tenantID, identityID, delivered)
	})
}

// RecordInServiceAgain records that the certificate from before an ordered rollout that was
// taken back is the one in service.
func (o *Orchestrator) RecordInServiceAgain(ctx context.Context, tenantID, fingerprint string) error {
	return o.recordInService(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) (store.CertificatesInService, error) {
		return o.store.CertificateKeptInServiceTx(ctx, tx, tenantID, fingerprint)
	})
}

// recordInService appends what read says changed. The event takes the tenant's certificate
// order before it is appended, and what it names is read again under that order.
func (o *Orchestrator) recordInService(ctx context.Context, tenantID string, read func(context.Context, pgx.Tx) (store.CertificatesInService, error)) error {
	// Most receipts change nothing, and a look costs no lock.
	var change store.CertificatesInService
	if err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) (err error) {
		change, err = read(ctx, tx)
		return err
	}); err != nil || change.Empty() {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.LockCertificateMetadataOrderTx(ctx, tx, tenantID); err != nil {
			return err
		}
		change, err := read(ctx, tx)
		if err != nil || change.Empty() {
			return err
		}
		data, err := json.Marshal(projections.CertificateInServiceAgain{Restored: change.Restored, Superseded: change.Superseded})
		if err != nil {
			return err
		}
		var recorded events.Event
		return o.emitPreparedTx(ctx, tx, events.Event{Type: projections.EventCertificateInServiceAgain, TenantID: tenantID, Data: data}, true, &recorded)
	})
}

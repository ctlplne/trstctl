// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

// validationRecordOverdue is how long the removal of a validation record may keep
// failing before somebody is told.
const validationRecordOverdue = 24 * time.Hour

// runLeftValidationRecordNoticesAt warns, once for each record, about validation
// TXT records that trstctl made and has not been able to remove for a day.
func (s *Server) runLeftValidationRecordNoticesAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil {
		return 0, nil
	}
	tenants, err := s.store.ListTenants(ctx)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant.TenantID, "validation record notices")
		if err == nil && ready {
			var n int
			n, err = s.queueLeftValidationRecordNotices(ctx, tenant.TenantID, now)
			queued += n
			if err != nil {
				err = s.lifecycleTenantError("validation record notices", tenant.TenantID, err)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return queued, errors.Join(errs...)
}

func (s *Server) queueLeftValidationRecordNotices(ctx context.Context, tenant string, now time.Time) (int, error) {
	var left [][]byte
	if err := s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT payload FROM outbox
			WHERE tenant_id = $1 AND destination = $2 AND status <> 'delivered' AND created_at < $3
			ORDER BY id LIMIT 100`, tenant, destinationACMEDNS01Cleanup, now.Add(-validationRecordOverdue))
		if err != nil {
			return err
		}
		left, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
		return err
	}); err != nil {
		return 0, err
	}
	queued := 0
	for _, body := range left {
		var record acmeDNS01OutboxPayload
		if err := json.Unmarshal(body, &record); err != nil {
			return queued, err
		}
		key := "dns-record-left:" + crypto.SHA256Hex([]byte(record.ConfigID+"\x00"+record.RecordName+"\x00"+record.Value))
		payload, err := json.Marshal(notify.Alert{
			Kind: notify.KindValidationRecordLeft, TenantID: tenant, OperationID: key, Subject: record.RecordName,
			Severity: notify.AlertSeverityWarning,
			Detail: "trstctl has not been able to remove the validation TXT record " + record.RecordName +
				" for a day. It keeps trying. Repair the credential or permission of its DNS provider configuration, or remove the record by hand.",
		})
		if err != nil {
			return queued, err
		}
		if err := s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, key)
			if err != nil || done {
				return err
			}
			inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: tenant, Destination: notify.DestinationDrift, IdempotencyKey: key, Payload: payload,
			})
			if inserted {
				queued++
			}
			return err
		}); err != nil {
			return queued, err
		}
	}
	return queued, nil
}

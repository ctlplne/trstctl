// SPDX-License-Identifier: BUSL-1.1

package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

// ResolveExpiryContacts checks team warnings whose first scan found nobody
// eligible. Never send another group warning or start a second response chain.
// As with the initial alert, delivery and human decisions emit their own events.
func (m *Manager) ResolveExpiryContacts(ctx context.Context, tenant string, now time.Time) error {
	if m.cfg.ExpiryOwners == nil {
		return nil
	}
	before := now.Add(m.cfg.AlertBefore)
	ids, err := m.store.PendingExpiryContactIDs(ctx, tenant, now, before)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		err := m.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			cert, payload, err := m.store.LockPendingExpiryContactTx(ctx, tx, tenant, id, now, before)
			if err != nil || cert == "" {
				return err
			}
			var group notify.Alert
			if json.Unmarshal(payload, &group) != nil || group.Kind != notify.KindCertificateExpiry ||
				group.TenantID != tenant || group.CertificateID != cert || group.Response != nil || group.Recipient != nil {
				return errors.New("lifecycle: invalid team expiry warning")
			}
			// Use the current threshold, not the remaining time at the
			// original scan. The stored team receipt remains unchanged.
			days := expiryThresholdDays(now, group.NotAfter)
			group.ThresholdDays, group.Severity = &days, expirySeverity(days)
			notice, err := m.cfg.ExpiryOwners.FirstContactTx(ctx, tx, group, now)
			if err != nil {
				return err
			}
			if notice == nil {
				return m.store.FinishExpiryContactCheckTx(ctx, tx, tenant, id, &now)
			}
			if err := m.queueFirstExpiryRequest(ctx, tx, *notice); err != nil {
				return err
			}
			return m.store.FinishExpiryContactCheckTx(ctx, tx, tenant, id, nil)
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) queueFirstExpiryRequest(ctx context.Context, tx pgx.Tx, notice notify.Alert) error {
	personal, err := json.Marshal(notice)
	if err != nil {
		return err
	}
	key := "expiry-person:" + notice.CertificateID
	inserted, err := m.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
		TenantID: notice.TenantID, Destination: notify.DestinationExpiryOwner, IdempotencyKey: key, Payload: personal,
	})
	if err != nil || !inserted {
		return err
	}
	r := notice.Response
	return m.store.ScheduleExpiryResponseTx(ctx, tx, notice.TenantID, key, r.ResponderRef, r.DueAt, notice.CertificateID, r.Ownership)
}

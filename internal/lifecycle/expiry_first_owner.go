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

// ResolveExpiryContacts checks opted-in warnings with no eligible person
// and exhausted chains that have since changed owner. Start at most one
// personal chain per assignment and never repeat the team warning.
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
			work, err := m.store.LockPendingExpiryContactTx(ctx, tx, tenant, id, now, before)
			if err != nil || work.CertificateID == "" {
				return err
			}
			var group notify.Alert
			if json.Unmarshal(work.Payload, &group) != nil || group.Kind != notify.KindCertificateExpiry ||
				group.TenantID != tenant || group.CertificateID != work.CertificateID || group.Response != nil || group.Recipient != nil {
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
			key := "expiry-person:" + notice.CertificateID
			if work.Exhausted {
				// Recheck the effective assignment under the certificate lock. A
				// concurrent move may have changed the source of inherited ownership.
				r := notice.Response
				if r == nil || r.Ownership == nil || (!work.PriorInterim && r.Ownership.Interim) || (work.PriorInterim == r.Ownership.Interim && r.Ownership.Sequence <= work.PriorSequence) {
					return m.store.FinishExpiryContactCheckTx(ctx, tx, tenant, id, &now)
				}
				key = "expiry-reassigned:" + notice.CertificateID + ":" + r.AssignmentRef(tenant)
				notice.Detail = "Certificate ownership changed after the last unanswered warning. " + notify.ExpiryInstructions(r.Position, true, r.DueAt)
				if r.Ownership.Interim {
					notice.Detail = notify.InterimExpiryInstructions(r.Position, r.DueAt)
				}
				notice.Detail += r.ShortDeadlineNote(notice.NotAfter)
			}
			if err := m.queueExpiryRequest(ctx, tx, *notice, key); err != nil {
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

func (m *Manager) queueExpiryRequest(ctx context.Context, tx pgx.Tx, notice notify.Alert, key string) error {
	personal, err := json.Marshal(notice)
	if err != nil {
		return err
	}
	inserted, err := m.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
		TenantID: notice.TenantID, Destination: notify.DestinationExpiryOwner, IdempotencyKey: key, Payload: personal,
	})
	if err != nil || !inserted {
		return err
	}
	r := notice.Response
	return m.store.ScheduleExpiryResponseTx(ctx, tx, notice.TenantID, key, r.ResponderRef, r.DueAt, notice.CertificateID, r.Ownership)
}

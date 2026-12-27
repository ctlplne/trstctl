// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// failingRenewalBatch bounds one tenant's reminders per sweep; the rest follow on the next pass.
const failingRenewalBatch = 500

// The marks of a failing renewal, as the part of the time left at the first failure
// that is still ahead. The last one is the end of the certificate.
const (
	failingRenewalHalf    = "half"
	failingRenewalQuarter = "quarter"
	failingRenewalEnded   = "ended"
)

// failingRenewalMark is the latest mark that has passed at now, or "" when none has.
// The time left is counted from the first failure, so a certificate that failed
// to renew close to its end is reminded about sooner, in absolute terms.
func failingRenewalMark(r store.FailingRenewal, now time.Time) string {
	if r.Since.IsZero() || !r.NotAfter.After(r.Since) {
		if !now.Before(r.NotAfter) {
			return failingRenewalEnded
		}
		return ""
	}
	left := r.NotAfter.Sub(r.Since)
	switch {
	case !now.Before(r.NotAfter):
		return failingRenewalEnded
	case !now.Before(r.NotAfter.Add(-left / 4)):
		return failingRenewalQuarter
	case !now.Before(r.NotAfter.Add(-left / 2)):
		return failingRenewalHalf
	}
	return ""
}

// runFailingRenewalRemindersAt warns again, with the cause, about each identity whose
// renewal keeps failing: when half and when a quarter of the time left at its first
// failure remains, and when its certificate ends. The failure notice itself is sent
// once per failed attempt, and attempts grow further apart.
func (s *Server) runFailingRenewalRemindersAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil {
		return 0, nil
	}
	tenants, err := s.store.TenantsWithFailingRenewals(ctx)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "failing renewal reminders")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ready {
			continue
		}
		n, err := s.queueFailingRenewalReminders(ctx, tenant, now)
		queued += n
		if err != nil {
			if tenantErr := s.lifecycleTenantError("failing renewal reminders", tenant, err); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
		}
	}
	return queued, errors.Join(errs...)
}

func (s *Server) queueFailingRenewalReminders(ctx context.Context, tenant string, now time.Time) (int, error) {
	failing, err := sweepPage(s, "failing-renewals", tenant, failingRenewalBatch,
		func(after *store.FailingRenewalPosition) ([]store.FailingRenewal, error) {
			return s.store.ListFailingRenewals(ctx, tenant, after, failingRenewalBatch)
		}, func(r store.FailingRenewal) store.FailingRenewalPosition {
			return store.FailingRenewalPosition{NotAfter: r.NotAfter, IdentityID: r.IdentityID}
		})
	if err != nil {
		return 0, err
	}
	queued := 0
	var failures store.RowFailures
	for _, renewal := range failing {
		inserted, err := s.queueFailingRenewalReminder(ctx, tenant, renewal, now)
		if err != nil {
			if stop := failures.Keep(ctx, "identity "+renewal.IdentityID, err); stop != nil {
				return queued, stop
			}
			continue
		}
		if inserted {
			queued++
		}
	}
	return queued, failures.Err()
}

// queueFailingRenewalReminder queues the notice one failing renewal is due for, once.
func (s *Server) queueFailingRenewalReminder(ctx context.Context, tenant string, renewal store.FailingRenewal, now time.Time) (bool, error) {
	mark := failingRenewalMark(renewal, now)
	if mark == "" {
		return false, nil
	}
	key := failingRenewalNoticeKey(renewal, mark)
	cause := ""
	if failure, found, err := s.store.LatestRenewalFailure(ctx, tenant, renewal.IdentityID, false); err != nil {
		return false, err
	} else if found {
		cause = failure.Cause
	}
	var owner store.Owner
	if renewal.OwnerID != "" {
		if found, err := s.store.GetOwner(ctx, tenant, renewal.OwnerID); err == nil {
			owner = found
		} else if !store.IsNotFound(err) {
			return false, err
		}
	}
	served := store.Certificate{NotBefore: &renewal.NotBefore, NotAfter: &renewal.NotAfter}
	next, err := s.nextFailedRenewalTry(ctx, tenant, store.Identity{ID: renewal.IdentityID,
		Status: string(orchestrator.StateRenewalFailed), Attributes: renewal.Attributes}, served, now)
	if err != nil {
		return false, err
	}
	payload, err := json.Marshal(failingRenewalNotice(tenant, renewal, mark, key, cause, owner, next, now))
	if err != nil {
		return false, err
	}
	inserted := false
	err = s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		// A later pass keeps the first notice of a mark, whatever changed since.
		done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, key)
		if err != nil || done {
			return err
		}
		inserted, err = s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenant, Destination: notify.DestinationRenewalFailure,
			IdempotencyKey: key, Payload: payload,
		})
		return err
	})
	return inserted, err
}

// One notice per mark of one incident of one certificate.
func failingRenewalNoticeKey(r store.FailingRenewal, mark string) string {
	return "renewal-failing:" + r.IdentityID + ":" + r.Fingerprint + ":" + r.Since.UTC().Format(time.RFC3339) + ":" + mark
}

func failingRenewalNotice(tenant string, r store.FailingRenewal, mark, key, cause string, owner store.Owner, next, now time.Time) notify.Alert {
	var when string
	switch mark {
	case failingRenewalHalf:
		when = "Half of the time that was left at the first failure has passed."
	case failingRenewalQuarter:
		when = "A quarter of the time that was left at the first failure remains."
	default:
		when = "The certificate it serves has ended."
	}
	detail := "The renewal of " + r.Name + " still fails. " + when + " The certificate it serves ends at " +
		notify.TimeText(r.NotAfter) + "."
	if cause != "" {
		detail += " Why: " + cause
	}
	if next.After(now) && next.Before(now.AddDate(1, 0, 0)) {
		detail += " The next try is at " + notify.TimeText(next) + "."
	} else if !next.Before(now.AddDate(1, 0, 0)) {
		detail += " It waits for the outside CA to decide on its request."
	}
	detail += " trstctl tries again by itself; Retry renewal on /identities?identity=" + r.IdentityID + " tries now."
	return notify.Alert{
		Kind: notify.KindRenewalFailed, TenantID: tenant, OperationID: key,
		IdentityID: r.IdentityID, Subject: r.Name,
		OwnerID: r.OwnerID, OwnerName: owner.Name, OwnerEmail: owner.Email,
		CertificateFingerprint: r.Fingerprint, NotAfter: r.NotAfter,
		Severity: notify.AlertSeverityWarning, Detail: detail,
	}
}

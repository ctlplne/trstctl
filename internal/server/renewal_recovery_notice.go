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

// renewalRecoveryNoticeWindow is how far back the lifecycle sweep looks for a
// renewal recovery to announce. A control plane that was down longer than this
// after a recovery does not announce it late; the identity page still shows it.
const renewalRecoveryNoticeWindow = 24 * time.Hour

// renewalRecoveryNoticeBatch bounds one tenant's notices per sweep; the rest
// are announced on the next pass.
const renewalRecoveryNoticeBatch = 500

// runRenewalRecoveryNoticesAt announces, once each, the renewal incidents that
// ended in (now-window, now]: the identity is deployed again after a failed
// renewal. Without it an operator who received the failure notice cannot tell
// from mail that the incident is over.
func (s *Server) runRenewalRecoveryNoticesAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil {
		return 0, nil
	}
	since := now.Add(-renewalRecoveryNoticeWindow)
	tenants, err := s.store.TenantsWithRenewalRecoveries(ctx, since, now)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "renewal recovery notices")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ready {
			continue
		}
		n, err := s.queueRenewalRecoveryNotices(ctx, tenant, since, now)
		queued += n
		if err != nil {
			if tenantErr := s.lifecycleTenantError("renewal recovery notices", tenant, err); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
		}
	}
	return queued, errors.Join(errs...)
}

func (s *Server) queueRenewalRecoveryNotices(ctx context.Context, tenant string, since, now time.Time) (int, error) {
	recoveries, err := sweepPage(s, "renewal-recoveries", tenant, renewalRecoveryNoticeBatch,
		func(after *int64) ([]store.RenewalRecovery, error) {
			var from int64
			if after != nil {
				from = *after
			}
			return s.store.ListRenewalRecoveries(ctx, tenant, since, now, from, renewalRecoveryNoticeBatch)
		}, func(r store.RenewalRecovery) int64 { return r.Sequence })
	if err != nil {
		return 0, err
	}
	queued := 0
	for _, recovery := range recoveries {
		key := renewalRecoveryNoticeKey(recovery)
		var owner store.Owner
		if recovery.OwnerID != "" {
			if found, err := s.store.GetOwner(ctx, tenant, recovery.OwnerID); err == nil {
				owner = found
			} else if !store.IsNotFound(err) {
				return queued, err
			}
		}
		payload, err := json.Marshal(renewalRecoveryNotice(tenant, recovery, owner))
		if err != nil {
			return queued, err
		}
		if err := s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			// A later pass must not rebuild this notice from owner details
			// that changed since: the first notice stands.
			done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, key)
			if err != nil || done {
				return err
			}
			inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: tenant, Destination: notify.DestinationRenewalRecovered,
				IdempotencyKey: key, Payload: payload,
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

// One notice per recovery: the identity and the recovering transition's own
// time, which a projection rebuild reproduces.
func renewalRecoveryNoticeKey(r store.RenewalRecovery) string {
	return "renewal-recovered:" + r.IdentityID + ":" + r.OccurredAt.UTC().Format(time.RFC3339Nano)
}

func renewalRecoveryNotice(tenant string, r store.RenewalRecovery, owner store.Owner) notify.Alert {
	how := "a retried renewal issued and deployed a new certificate."
	if r.Reason == store.RenewalServedConfirmedReason {
		how = "a later check found the new certificate at its listener."
	} else if !r.NewCertificate() {
		how = "an operator accepted the certificate it serves and cleared the failure; no new certificate was issued."
	}
	return notify.Alert{
		Kind: notify.KindRenewalRecovered, TenantID: tenant,
		OperationID: renewalRecoveryNoticeKey(r),
		IdentityID:  r.IdentityID, Subject: r.Name,
		OwnerID: r.OwnerID, OwnerName: owner.Name, OwnerEmail: owner.Email,
		Severity: notify.AlertSeverityInformational,
		Detail: "The renewal incident for " + r.Name + " ended at " + r.OccurredAt.UTC().Format(time.RFC3339) +
			": " + how + " Open /identities?identity=" + r.IdentityID + " to see its history.",
	}
}

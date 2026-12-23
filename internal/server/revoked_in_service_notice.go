// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	// Revocations are announced ten minutes at a time and not before ten more have passed:
	// one decision that revokes a thousand identities is one notice for each owner, and who
	// replaces the certificate or stops the service at once hears nothing.
	revokedInServiceInterval = 10 * time.Minute
	// A control plane that was down longer than this does not announce a revocation late.
	revokedInServiceWindow = 24 * time.Hour
	revokedInServiceLimit  = 20000
	revokedInServiceNamed  = 5
)

// runRevokedInServiceNoticesAt says, once for each owner and interval, which services
// still present a certificate that was revoked together with its identity. trstctl renews
// such an identity no more, so nothing replaces that certificate unless a person does.
func (s *Server) runRevokedInServiceNoticesAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil {
		return 0, nil
	}
	until := now.UTC().Add(-revokedInServiceInterval).Truncate(revokedInServiceInterval)
	since := until.Add(-revokedInServiceWindow)
	if done := time.Unix(s.revokedInServiceUntil.Load(), 0).UTC(); done.After(since) {
		since = done
	}
	if !until.After(since) {
		return 0, nil
	}
	tenants, err := s.store.TenantsWithRevokedIdentities(ctx, since, until)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "revoked certificates in service")
		if err == nil && ready {
			var n int
			n, err = s.queueRevokedInServiceNotices(ctx, tenant, since, until)
			queued += n
			if err != nil {
				err = s.lifecycleTenantError("revoked certificates in service", tenant, err)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		s.revokedInServiceUntil.Store(until.Unix())
	}
	return queued, errors.Join(errs...)
}

func (s *Server) queueRevokedInServiceNotices(ctx context.Context, tenant string, since, until time.Time) (int, error) {
	rows, err := s.store.ListRevokedInService(ctx, tenant, since, until, revokedInServiceLimit)
	if err != nil {
		return 0, err
	}
	groups, order := map[string][]store.RevokedInService{}, []string{}
	for _, row := range rows {
		key := revokedInServiceNoticeKey(row)
		if _, seen := groups[key]; !seen {
			order = append(order, key)
		}
		groups[key] = append(groups[key], row)
	}
	queued := 0
	for _, key := range order {
		group := groups[key]
		var owner store.Owner
		if found, err := s.store.GetOwner(ctx, tenant, group[0].OwnerID); err == nil {
			owner = found
		} else if !store.IsNotFound(err) {
			return queued, err
		}
		payload, err := json.Marshal(revokedInServiceNotice(tenant, key, group, owner))
		if err != nil {
			return queued, err
		}
		if err := s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			// The first notice of an interval stands: a later pass would build another
			// one from what was replaced or renamed since.
			done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, key)
			if err != nil || done {
				return err
			}
			inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: tenant, Destination: notify.DestinationRevocation, IdempotencyKey: key, Payload: payload,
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

func revokedInServiceNoticeKey(r store.RevokedInService) string {
	return "revoked-in-service:" + r.OwnerID + ":" + r.RevokedAt.UTC().Truncate(revokedInServiceInterval).Format(time.RFC3339)
}

func revokedInServiceNotice(tenant, key string, group []store.RevokedInService, owner store.Owner) notify.Alert {
	alert := notify.Alert{
		Kind: notify.KindRevokedInService, TenantID: tenant, OperationID: key,
		OwnerID: group[0].OwnerID, OwnerName: owner.Name, OwnerEmail: owner.Email,
		Severity: notify.AlertSeverityCritical,
	}
	const next = "trstctl renews a revoked identity no more, so nothing replaces it. Authorize a new certificate for the destination: preview an endpoint binding with replace_identity_id set to the identity. If the service has ended, stop it and retire the identity."
	if len(group) == 1 {
		one := group[0]
		alert.IdentityID, alert.Subject, alert.Serial = one.IdentityID, one.Name, one.Serial
		alert.Detail = fmt.Sprintf("Destination %s still holds the certificate that was revoked with its identity at %s. %s Open /identities?identity=%s.",
			one.Target, one.RevokedAt.UTC().Format(time.RFC3339), next, one.IdentityID)
		return alert
	}
	names := make([]string, 0, revokedInServiceNamed)
	for _, row := range group[:min(len(group), revokedInServiceNamed)] {
		names = append(names, row.Name)
	}
	who := strings.Join(names, ", ")
	if more := len(group) - len(names); more > 0 {
		who += fmt.Sprintf(" and %d more", more)
	}
	alert.Subject = fmt.Sprintf("%d services", len(group))
	alert.Detail = fmt.Sprintf("%s still present the certificates that were revoked with their identities from %s on. %s Open /identities and filter by Revoked.",
		who, group[0].RevokedAt.UTC().Format(time.RFC3339), next)
	return alert
}

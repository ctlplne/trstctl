// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// orderedRolloutHeardAt is when people hear of a wait; a test hears at once.
var orderedRolloutHeardAt = orderedrollout.HeardAt

// noticeOrderedRollout tells what is new about a run to the owner of the certificate,
// and to the owners of the destinations that hold it up.
func (s *Server) noticeOrderedRollout(ctx context.Context, tenantID string, plan orderedrollout.Plan, run orderedrollout.Run) error {
	if s.outbox == nil {
		return nil
	}
	ident, err := s.store.GetIdentity(ctx, tenantID, run.IdentityID)
	if err != nil {
		return err
	}
	waiting, err := s.OrderedRolloutWaiting(ctx, tenantID, plan, run)
	if err != nil {
		return err
	}
	waits := make([]orderedrollout.Wait, 0, len(waiting))
	for _, w := range waiting {
		waits = append(waits, orderedrollout.Wait{DestinationID: w.DestinationID, Name: w.Name, Phase: orderedrollout.Phase(w.Phase),
			Since: w.Since, Heard: orderedRolloutHeardAt(run, w.Since), Why: w.Why, LookAt: w.LookAt})
	}
	for _, notice := range orderedrollout.Notices(plan, run, waits, ident.Name, time.Now().UTC()) {
		if err := s.sendRolloutNotice(ctx, tenantID, ident, plan, run, notice); err != nil {
			return err
		}
		if notice.Reminder == 0 {
			continue
		}
		if _, err := s.orch.ApplyOrderedRollout(ctx, tenantID, run.ID, "", orderedrollout.Input{Kind: orderedrollout.InputReminded, Generation: notice.Reminder}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) sendRolloutNotice(ctx context.Context, tenantID string, ident store.Identity, plan orderedrollout.Plan,
	run orderedrollout.Run, notice orderedrollout.Notice,
) error {
	owners := []string{ident.OwnerID}
	for _, destinationID := range notice.Stuck {
		destination, _, ok := plan.Destination(destinationID)
		if !ok {
			continue
		}
		place := []string{destination.OwnerID}
		if destination.OwnerID == "" {
			// Nobody was named: whoever answers for the certificates bound there.
			var err error
			if place, err = s.store.IdentityOwnersAtDestination(ctx, tenantID, destinationID); err != nil {
				return err
			}
		}
		for _, owner := range place {
			if !slices.Contains(owners, owner) {
				owners = append(owners, owner)
			}
		}
	}
	alert := notify.Alert{Kind: notify.KindRenewalFailed, TenantID: tenantID, IdentityID: ident.ID,
		Subject: ident.Name, Headline: notice.Headline, Detail: notice.Detail, Severity: notify.AlertSeverityWarning}
	destination := notify.DestinationRenewalFailure
	if notice.Kind == orderedrollout.NoticeFinished {
		alert.Kind, destination = notify.KindRenewalRecovered, notify.DestinationRenewalRecovered
	}
	if notice.Failing {
		alert.Severity = notify.AlertSeverityCritical
	}
	if run.Old != nil && !run.Old.NotAfter.IsZero() && (notice.Kind == orderedrollout.NoticeStopped || notice.Kind == orderedrollout.NoticeWaiting) {
		alert.CertificateFingerprint, alert.NotAfter = run.Old.Fingerprint, run.Old.NotAfter
		alert.Detail += " The old certificate ends at " + notify.TimeText(run.Old.NotAfter) + "."
		if time.Until(run.Old.NotAfter) < 7*24*time.Hour {
			alert.Severity = notify.AlertSeverityCritical
		}
	}
	for i, ownerID := range owners {
		key := notice.Key
		if i > 0 {
			key += ":" + ownerID
		}
		alert.OperationID, alert.OwnerID, alert.OwnerName, alert.OwnerEmail = key, ownerID, "", ""
		if owner, err := s.store.GetOwner(ctx, tenantID, ownerID); err == nil {
			alert.OwnerName, alert.OwnerEmail = owner.Name, owner.Email
		} else if !store.IsNotFound(err) {
			return err
		}
		payload, err := json.Marshal(alert)
		if err != nil {
			return err
		}
		if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenantID, key)
			if err != nil || done {
				return err
			}
			_, err = s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: destination, IdempotencyKey: key, Payload: payload})
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

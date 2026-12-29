// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// blockedRenewalBatch bounds how many renewals under way one sweep looks at. The
// next sweep goes on where it stopped.
const blockedRenewalBatch = 500

func (s *Server) renewalBlock(ctx context.Context, tenant string, identity store.Identity) (store.RenewalBlock, error) {
	var external func(context.Context, string, string) (bool, error)
	if s.externalCAs != nil {
		external = func(ctx context.Context, tenantID, id string) (bool, error) {
			cas, err := s.externalCAs.ListExternalCAs(ctx, tenantID)
			if err != nil {
				return false, err
			}
			for _, c := range cas {
				if c.ID == id {
					return c.Status == "available", nil
				}
			}
			return false, nil
		}
	}
	return s.store.RenewalBlockFor(ctx, tenant, identity, external)
}

// holdBlockedRenewals ends the renewals under way that nothing can carry out any
// more, such as one whose destination was switched off: left as "renewing" it
// would look as if somebody were at work until the certificate ended.
func (s *Server) holdBlockedRenewals(ctx context.Context) error {
	var after store.UnfinishedRenewal
	if last := s.blockedRenewalsSeen.Load(); last != nil {
		after = *last
	}
	renewing, err := s.store.RenewingIdentities(ctx, after, blockedRenewalBatch)
	if err != nil {
		return fmt.Errorf("renewals under way: %w", err)
	}
	if len(renewing) == blockedRenewalBatch {
		s.blockedRenewalsSeen.Store(&renewing[len(renewing)-1])
	} else {
		s.blockedRenewalsSeen.Store(nil)
	}
	var failures []error
	for _, renewal := range renewing {
		ready, err := s.lifecycleTenantReady(ctx, renewal.TenantID, "blocked renewal")
		if err != nil {
			failures = append(failures, err)
		}
		if err != nil || !ready {
			continue
		}
		identity, err := s.store.GetIdentity(ctx, renewal.TenantID, renewal.IdentityID)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		block, err := s.renewalBlock(ctx, renewal.TenantID, identity)
		if err != nil {
			failures = append(failures, fmt.Errorf("blocked renewal of identity %s: %w", identity.ID, err))
			continue
		}
		if !block.Blocked() {
			continue
		}
		err = s.orch.Transition(ctx, renewal.TenantID, identity.ID, orchestrator.StateRenewalFailed, "the renewal is held: "+block.Reason)
		if err != nil && !errors.Is(err, orchestrator.ErrInvalidTransition) {
			failures = append(failures, fmt.Errorf("blocked renewal of identity %s: %w", identity.ID, err))
		}
	}
	return errors.Join(failures...)
}

// warnBlockedRenewal tells the owner, once for each certificate and reason, that
// a certificate which is due cannot be renewed. It comes when the renewal would
// have started, so there is still time to put it right.
func (s *Server) warnBlockedRenewal(ctx context.Context, tenant string, identity store.Identity, served store.Certificate, block store.RenewalBlock) error {
	s.logger.Warn("lifecycle renewal held", slog.String("tenant_id", tenant), slog.String("identity_id", identity.ID), slog.String("reason", block.Code))
	if s.outbox == nil || s.notifications == nil || served.NotAfter == nil {
		return nil
	}
	var owner store.Owner
	if found, err := s.store.GetOwner(ctx, tenant, identity.OwnerID); err == nil {
		owner = found
	} else if !store.IsNotFound(err) {
		return err
	}
	key := "renewal-blocked:" + identity.ID + ":" + served.Fingerprint + ":" + block.Code
	ends, severity := " ends at ", notify.AlertSeverityWarning
	if served.NotAfter.Before(time.Now()) {
		ends, severity = " ended at ", notify.AlertSeverityCritical
	}
	payload, err := json.Marshal(notify.Alert{
		Kind: notify.KindRenewalFailed, TenantID: tenant, OperationID: key, IdentityID: identity.ID, Subject: identity.Name,
		OwnerID: identity.OwnerID, OwnerName: owner.Name, OwnerEmail: owner.Email,
		CertificateFingerprint: served.Fingerprint, NotAfter: *served.NotAfter, Severity: severity,
		Detail: identity.Name + " cannot be renewed. The certificate it serves" + ends + notify.TimeText(*served.NotAfter) + ". Why: " +
			block.Reason + ". See /identities?identity=" + identity.ID + ".",
	})
	if err != nil {
		return err
	}
	return s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, key)
		if err != nil || done {
			return err
		}
		_, err = s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenant, Destination: notify.DestinationRenewalFailure, IdempotencyKey: key, Payload: payload,
		})
		return err
	})
}

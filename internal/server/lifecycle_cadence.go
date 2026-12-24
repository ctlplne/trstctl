// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	// shortCertificateLife is the longest lifetime whose last third is not many times
	// the scheduler's own interval. Such a certificate is checked when it is due; the
	// next regular check could come after it has expired.
	shortCertificateLife = 15 * time.Minute
	// minLifecycleSweepGap keeps many short-lived certificates from turning the
	// scheduler into a busy loop.
	minLifecycleSweepGap = 2 * time.Second

	// unfinishedRenewalAfter is longer than any gap between two steps of a live renewal.
	unfinishedRenewalAfter = 10 * time.Minute
	unfinishedRenewalBatch = 200

	// Between two renewals that the scheduler starts for one failing identity. It
	// doubles from the first to the second, so a certificate authority that is down for a
	// day costs a handful of attempts and warnings instead of a hundred.
	firstFailedRenewalWait = 10 * time.Minute
	maxFailedRenewalWait   = 6 * time.Hour
)

// nextLifecycleSweep is how long the scheduler waits after a sweep that began at started.
func (s *Server) nextLifecycleSweep(ctx context.Context, started time.Time) time.Duration {
	interval := s.lifecycleSweepInterval()
	wait := time.Until(started.Add(interval))
	if s.lifecycleRenewBefore > 0 {
		due, found, err := s.store.NextShortRenewalDue(ctx, time.Now().UTC(), interval, shortCertificateLife)
		if err != nil && ctx.Err() == nil && s.logger != nil {
			s.logger.Warn("lifecycle scheduler could not read when the next short-lived certificate is due", slog.String("error", err.Error()))
		}
		if err == nil && found {
			wait = min(wait, time.Until(due))
		}
	}
	if s.notifications != nil && s.notifications.ExpiryOwners() != nil {
		due, found, err := s.store.NextExpiryAnswerDue(ctx, time.Now().UTC(), interval)
		if err != nil && ctx.Err() == nil && s.logger != nil {
			s.logger.Warn("lifecycle scheduler could not read when the next personal request runs out", slog.String("error", err.Error()))
		}
		if err == nil && found {
			wait = min(wait, time.Until(due))
		}
	}
	return max(wait, min(interval, minLifecycleSweepGap))
}

// failUnfinishedRenewals marks a renewal as failed when nothing is left that could end
// it. The certificate authority may have refused it for longer than its job has attempts.
// The failure is announced, and a later sweep starts the renewal again.
func (s *Server) failUnfinishedRenewals(ctx context.Context, now time.Time) error {
	stuck, err := s.store.UnfinishedRenewals(ctx, now.Add(-unfinishedRenewalAfter), unfinishedRenewalBatch)
	if err != nil {
		return fmt.Errorf("unfinished renewals: %w", err)
	}
	var failures []error
	for _, renewal := range stuck {
		ready, err := s.lifecycleTenantReady(ctx, renewal.TenantID, "unfinished renewal")
		if err != nil {
			failures = append(failures, err)
		}
		if err != nil || !ready {
			continue
		}
		err = s.orch.Transition(ctx, renewal.TenantID, renewal.IdentityID, orchestrator.StateRenewalFailed,
			"the renewal used up its attempts without a new certificate")
		if errors.Is(err, orchestrator.ErrInvalidTransition) {
			continue // it moved on after the query
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("unfinished renewal of identity %s: %w", renewal.IdentityID, err))
			continue
		}
		if s.logger != nil {
			s.logger.Warn("a renewal ended without a new certificate; it is started again later",
				slog.String("tenant_id", renewal.TenantID), slog.String("identity_id", renewal.IdentityID))
		}
	}
	return errors.Join(failures...)
}

// failedRenewalWaits reports whether the scheduler leaves a failed renewal alone for now.
func (s *Server) failedRenewalWaits(ctx context.Context, tenant string, identity store.Identity, served store.Certificate, now time.Time) (bool, error) {
	if identity.Status != string(orchestrator.StateRenewalFailed) {
		return false, nil
	}
	failures, err := s.store.RenewalFailuresForIdentity(ctx, tenant, identity.ID)
	if err != nil {
		return false, err
	}
	return failures.HeldByCA || now.Before(failures.Last.Add(failedRenewalWait(failures.Count, served))), nil
}

// failedRenewalWait doubles with each failure in a row, but leaves at least twenty
// attempts in a certificate's life, however short that is.
func failedRenewalWait(failures int, served store.Certificate) time.Duration {
	if failures <= 0 {
		return 0
	}
	wait := maxFailedRenewalWait
	if doublings := failures - 1; doublings < 6 {
		wait = min(wait, firstFailedRenewalWait<<doublings)
	}
	if served.NotBefore != nil && served.NotAfter != nil {
		wait = min(wait, served.NotAfter.Sub(*served.NotBefore)/20)
	}
	return max(wait, 0)
}

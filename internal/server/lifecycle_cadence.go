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
	// A renewal that installed its certificate and only could not be checked is not a
	// failure to wait out: that certificate is renewed at its lead time.
	if identity.Status == string(orchestrator.StateRenewalFailed) {
		site, found, err := s.unconfirmedInstallation(ctx, tenant, identity.ID)
		if err != nil {
			return false, err
		}
		if found && site.Fingerprint == served.Fingerprint {
			later, err := s.store.HostRenewalQueuedAfter(ctx, tenant, identity.ID, site.OutboxID)
			if err != nil || !later {
				return false, err
			}
		}
	}
	next, err := s.nextFailedRenewalTry(ctx, tenant, identity, served, now)
	if err != nil {
		return false, err
	}
	return now.Before(next), nil
}

// nextFailedRenewalTry is the earliest time that the scheduler starts another renewal of a
// failed identity: the zero time for one that did not fail, and the far future while its
// external CA holds a request for its name.
func (s *Server) nextFailedRenewalTry(ctx context.Context, tenant string, identity store.Identity, served store.Certificate, now time.Time) (time.Time, error) {
	if identity.Status != string(orchestrator.StateRenewalFailed) {
		return time.Time{}, nil
	}
	failures, err := s.store.RenewalFailuresForIdentity(ctx, tenant, identity.ID)
	if err != nil {
		return time.Time{}, err
	}
	if failures.HeldByCA {
		return now.AddDate(100, 0, 0), nil
	}
	signed, err := s.store.HostRenewalSignatures(ctx, tenant, identity.ID, now, signatureWindow)
	if err != nil {
		return time.Time{}, err
	}
	selection, _ := endpointIssuingAuthority(identity.Attributes)
	return renewalRetryAt(retryInput{
		Failures: failures.Count, LastFailure: failures.Last, Signed: signed.Times, SignedSinceDeployed: signed.SinceDeployed,
		External: selection.Source == "external", Served: served, Now: now,
	}), nil
}

const (
	// Every new host job has a certificate signed for a new key. A host that refuses each
	// one must not use up what an outside CA allows for the same names in a week, because
	// the limit would still hold after somebody repaired the host.
	signatureWindow            = 7 * 24 * time.Hour
	signaturesBeforeDailyTries = 3
	dailyTryWait               = 24 * time.Hour
	externalSignaturesPerWeek  = 4
	signatureLimitOffEndingIn  = 48 * time.Hour
)

type retryInput struct {
	Failures    int
	LastFailure time.Time
	// Signed holds when a certificate was signed for the identity: since it was last
	// deployed, and in the last signatureWindow, oldest first.
	Signed []time.Time
	// SignedSinceDeployed counts the signatures after the identity was last deployed.
	SignedSinceDeployed int
	External            bool
	Served              store.Certificate
	Now                 time.Time
}

// renewalRetryAt tells failures before a signature (the waits of failedRenewalWait, which
// cost the CA nothing) from failures after one. After the third signature without an
// installation, a try comes once a day. With an outside CA, no more than four signatures
// are made for one identity in seven days, unless the certificate in service ends within
// two days.
func renewalRetryAt(in retryInput) time.Time {
	next := in.LastFailure.Add(failedRenewalWait(in.Failures, in.Served))
	if n := len(in.Signed); in.SignedSinceDeployed >= signaturesBeforeDailyTries && n > 0 {
		next = laterOf(next, in.Signed[n-1].Add(dailyTryWait))
	}
	endingSoon := in.Served.NotAfter != nil && in.Served.NotAfter.Sub(in.Now) < signatureLimitOffEndingIn
	if in.External && !endingSoon {
		recent := 0
		for _, at := range in.Signed {
			if at.After(in.Now.Add(-signatureWindow)) {
				recent++
			}
		}
		if recent >= externalSignaturesPerWeek {
			var inWindow []time.Time
			for _, at := range in.Signed {
				if at.After(in.Now.Add(-signatureWindow)) {
					inWindow = append(inWindow, at)
				}
			}
			// The earliest moment that fewer than four remain inside a week.
			next = laterOf(next, inWindow[len(inWindow)-externalSignaturesPerWeek].Add(signatureWindow))
		}
	}
	return next
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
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

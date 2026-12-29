// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/protocols/ari"
	"trstctl.com/trstctl/internal/store"
)

const upstreamARIQueuedGrace = 6 * time.Hour

func (s *Server) lifecycleRenewalReasonForCertificate(
	ctx context.Context, tenantID string, cert store.Certificate, now, fixedCutoff time.Time,
) (string, bool, error) {
	if cert.Status == "revoked" {
		// Only a revoked certificate that an endpoint still serves gets here, and that
		// one cannot wait for its last third or for the CA's window.
		return lifecycleRevokedRenewalReasonPrefix + cert.RevocationReason, true, nil
	}
	if cert.IssuingExternalCAID == "" {
		reason, due := lifecycleRenewalReason(cert, now, fixedCutoff)
		return reason, due, nil
	}
	observation, err := s.store.GetACMEUpstreamARI(ctx, tenantID, cert.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		reason, due := lifecycleRenewalReason(cert, now, fixedCutoff)
		return reason, due, nil
	}
	if err != nil {
		return "", false, err
	}
	if observation.AuthorityID != cert.IssuingExternalCAID || observation.Fingerprint != cert.Fingerprint {
		return "", false, errors.New("server: upstream ARI observation differs from served certificate")
	}
	reason, due := upstreamARIRenewalReason(cert, observation, now, fixedCutoff, s.lifecycleSweepInterval())
	return reason, due, nil
}

// The CA's fetched window is authoritative while it is available. Spread work
// deterministically within the window, but retain a short expiry emergency
// fallback so an impossible or stale CA hint cannot expire a serving leaf.
func upstreamARIRenewalReason(cert store.Certificate, observation store.ACMEUpstreamARI, now, fixedCutoff time.Time, interval time.Duration) (string, bool) {
	if cert.NotAfter == nil {
		return "", false
	}
	if observation.Status == "queued" && !observation.CanSchedule() && now.Sub(observation.UpdatedAt) < upstreamARIQueuedGrace {
		if !externalARIEmergencyDue(cert, now, interval) {
			return "", false
		}
		return lifecycleFixedRenewalReasonPrefix + cert.NotAfter.UTC().Format(time.RFC3339), true
	}
	if !observation.CanSchedule() {
		return lifecycleRenewalReason(cert, now, fixedCutoff)
	}
	window := ari.RenewalInfo{SuggestedWindow: ari.Window{
		Start: observation.WindowStart.UTC(), End: observation.WindowEnd.UTC(),
	}}
	if target, _ := plannedARIRenewal(cert, observation, now); !now.Before(target) {
		return fmt.Sprintf(lifecycleUpstreamARIRenewalReasonPrefix+"%s..%s",
			window.SuggestedWindow.Start.Format(time.RFC3339),
			window.SuggestedWindow.End.Format(time.RFC3339)), true
	}
	if externalARIEmergencyDue(cert, now, interval) {
		return lifecycleFixedRenewalReasonPrefix + cert.NotAfter.UTC().Format(time.RFC3339), true
	}
	return "", false
}

func externalARIEmergencyDue(cert store.Certificate, now time.Time, interval time.Duration) bool {
	if cert.NotAfter == nil {
		return false
	}
	lead := 24 * time.Hour
	if cert.NotBefore != nil {
		lifetime := cert.NotAfter.Sub(*cert.NotBefore)
		if lifetime > 0 {
			// A sweep can miss the start of the fallback by almost one tick.
			// Reserve another tick for issuance and delivery. Limit the reserve
			// to half the signed lifetime so a fresh leaf does not renew at once.
			reserve := 2 * min(interval, lifetime/4)
			lead = max(min(lead, lifetime/10), reserve)
		}
	}
	return !now.Before(cert.NotAfter.Add(-lead))
}

// plannedARIRenewal chooses the time of a renewal inside the CA's window, and says where
// it comes from. The choice is seeded by the certificate, so a restart does not move it.
// It is never later than the last sixth of the certificate's life, which leaves room for
// several failed attempts, and not before half of that life has passed unless the CA says
// that it must: its window has ended, or it gives an explanation. A window can cover the
// whole life of a certificate, and a free choice in it renews a fresh one again.
func plannedARIRenewal(cert store.Certificate, observation store.ACMEUpstreamARI, now time.Time) (time.Time, string) {
	window := ari.RenewalInfo{SuggestedWindow: ari.Window{
		Start: observation.WindowStart.UTC(), End: observation.WindowEnd.UTC(),
	}}
	seed := fnv.New64a()
	_, _ = seed.Write([]byte(cert.Fingerprint))
	target := ari.RenewAt(window, int64(seed.Sum64()>>1))
	suggested := fmt.Sprintf("the CA suggests renewal between %s and %s",
		window.SuggestedWindow.Start.Format(time.RFC3339), window.SuggestedWindow.End.Format(time.RFC3339))
	switch {
	case !window.SuggestedWindow.End.After(now):
		return window.SuggestedWindow.Start, suggested + ", a window that has ended"
	case cert.NotAfter == nil || !window.SuggestedWindow.Start.Before(*cert.NotAfter):
		return target, suggested
	}
	if cert.NotBefore != nil && observation.ExplanationURL == "" {
		if half := cert.NotBefore.Add(cert.NotAfter.Sub(*cert.NotBefore) / 2); target.Before(half) {
			target, suggested = half.UTC(), suggested+"; it waits until half of the certificate's life has passed"
		}
	}
	if cert.NotBefore != nil {
		if last := cert.NotAfter.Add(-cert.NotAfter.Sub(*cert.NotBefore) / 6); target.After(last) {
			target, suggested = last.UTC(), suggested+"; it starts early enough to try again after a failure"
		}
	}
	return target, suggested
}

// plannedRenewal is when the scheduler renews a certificate that is not due yet, with the
// reason in words. It follows lifecycleRenewalReasonForCertificate.
func (s *Server) plannedRenewal(ctx context.Context, tenantID string, cert store.Certificate, now time.Time) (*time.Time, string, error) {
	if cert.NotAfter == nil || cert.Status == "revoked" || s.lifecycleRenewBefore <= 0 {
		return nil, "", nil
	}
	if cert.IssuingExternalCAID != "" {
		observation, err := s.store.GetACMEUpstreamARI(ctx, tenantID, cert.ID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, "", err
		}
		if err == nil && observation.CanSchedule() {
			at, because := plannedARIRenewal(cert, observation, now)
			return &at, because, nil
		}
	}
	at, because := cert.NotAfter.Add(-s.lifecycleRenewBefore), "the renewal lead time before the end"
	if cert.NotBefore != nil {
		third := ari.SuggestWindow(*cert.NotBefore, *cert.NotAfter, now, false).Start
		// A lead time as long as the certificate's life does not apply to a fresh one.
		if third.Before(at) || !at.After(*cert.NotBefore) {
			at, because = third, "a third of its life is left"
		}
	}
	at = at.UTC()
	return &at, because, nil
}

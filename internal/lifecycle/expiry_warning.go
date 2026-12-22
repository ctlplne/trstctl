// SPDX-License-Identifier: BUSL-1.1

package lifecycle

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// automaticRenewalWarningDue reports whether a certificate trstctl renews by
// itself should warn now. When both alertBefore and renewBefore cover its whole
// lifetime, as for a seven-day or an evaluation certificate, the scheduler
// renews it in the last third of its lifetime instead of at renewBefore, and a
// warning at alertBefore would arrive the moment it is issued and again for
// every successor while renewal is on time. Its warning waits until the end of
// its renewal window, the last sixth of its signed lifetime, so it means that
// renewal is overdue. Other certificates warn at alertBefore as configured, and
// so does every certificate a person renews.
func automaticRenewalWarningDue(c store.Certificate, now time.Time, alertBefore, renewBefore time.Duration) bool {
	if c.NotAfter == nil || c.NotBefore == nil {
		return true
	}
	notAfter, notBefore := c.NotAfter.UTC(), c.NotBefore.UTC()
	if !notAfter.After(notBefore) {
		return true
	}
	// The lifetime an operator gets starts at issuance, after the clock-skew
	// backdate. The signing anchor is exact for trstctl's own CAs; an issuance
	// receipt stands in for a selected external CA. A discovered certificate
	// has neither, so its signed start is used.
	start := notBefore
	if c.ValidityAnchor != nil && !c.ValidityAnchor.Before(notBefore) && c.ValidityAnchor.Before(notAfter) {
		start = c.ValidityAnchor.UTC()
	} else if c.Source == "issued" && c.IssuanceIdempotencyKey != "" &&
		!c.CreatedAt.Before(notBefore) && c.CreatedAt.Before(notAfter) {
		start = c.CreatedAt.UTC()
	}
	if alertBefore < notAfter.Sub(start) || renewBefore < notAfter.Sub(start) {
		return true
	}
	renewalWindowEnd := notAfter.Add(-notAfter.Sub(notBefore) / 6)
	return !now.Before(renewalWindowEnd)
}

// renewedAutomatically reports whether the lifecycle scheduler renews this
// certificate for an identity in service and no operator rollback holds that
// renewal: it renews without anyone acting. A renewal already under way counts:
// the pass that starts it also runs this check.
func (m *Manager) renewedAutomatically(ctx context.Context, tenantID string, c store.Certificate) (bool, error) {
	if c.ID == "" {
		return false, nil
	}
	serving, err := m.store.IdentitiesRenewingCertificate(ctx, tenantID, c.ID)
	if err != nil {
		return false, err
	}
	for _, ident := range serving {
		if _, paused := orchestrator.RenewalPausedTarget(ident); !paused {
			return true, nil
		}
	}
	return false, nil
}

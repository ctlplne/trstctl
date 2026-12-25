// SPDX-License-Identifier: BUSL-1.1

package lifecycle

import (
	"context"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/notify"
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

// expiryDetail says why a certificate raises a warning. The store lists a certificate that
// its own client renews only when that client did not ask for a new one, and client names
// how it enrolled.
func expiryDetail(c store.Certificate, client string) string {
	if c.Source == store.CertificateSourceCASigned {
		return "This CA certificate was signed for a key that trstctl does not hold. When it ends, every certificate " +
			"below it stops validating. Ask the key's owner for a new request, sign it before then, and install " +
			"the new certificate in that product"
	}
	if c.Status == "superseded" {
		// The list holds a replaced certificate only while an endpoint still serves it.
		return notify.ReplacementNotInstalled
	}
	if client == "" {
		return "certificate expiring within the alert window"
	}
	names := certificateNames(c)
	if client == store.KubernetesClient {
		return fmt.Sprintf("Its client has not asked for a new certificate. This certificate for %s came from a Kubernetes cluster. "+
			"Check that the trstctl or cert-manager controller in the cluster is running and that its Certificate is ready", names)
	}
	return fmt.Sprintf("Its client has not asked for a new certificate. This certificate for %s came from %s enrollment. "+
		"Check that the device is running, that it can reach trstctl, and that its enrollment or renewal job succeeds", names, client)
}

// certificateNames lists the names a certificate was issued for, a few at most.
func certificateNames(c store.Certificate) string {
	names := c.SANs
	if len(names) == 0 {
		return c.Subject
	}
	const shown = 3
	if len(names) > shown {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
	}
	return strings.Join(names, ", ")
}

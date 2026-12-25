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
// itself should warn now. A renewal that goes as planned needs no person, so the
// warning waits until the renewal is late: it starts renewBefore the end, or, when
// that covers the whole lifetime of a short certificate, in its last third, and it
// is late when half of that lead is left. People then still have that much time to
// act. Configured warning periods that are longer than this do not warn a healthy
// certificate. The caller applies the rule only to a certificate that trstctl
// renews. Any other warns at alertBefore as configured, so does one whose
// renewal is off, held or refused.
func automaticRenewalWarningDue(c store.Certificate, now time.Time, renewBefore time.Duration) bool {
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
	lead := renewBefore
	if renewBefore >= notAfter.Sub(start) {
		lead = notAfter.Sub(notBefore) / 3
	}
	renewalWindowEnd := notAfter.Add(-lead / 2)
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

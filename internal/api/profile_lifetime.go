// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

func validateProfileSigningLifetime(name string, maximum time.Duration, issuerSource string) error {
	// An external CA owns its validity rules; selecting it must not silently
	// apply the local signer's backdate.
	if issuerSource != endpointIssuerPlatform && issuerSource != endpointIssuerPrivate {
		return nil
	}
	skew := crypto.IssuanceBackdateSkew()
	if maximum > 0 && maximum <= skew {
		refusal := errStatus(http.StatusUnprocessableEntity, fmt.Sprintf(
			"certificate profile %q maximum validity %s leaves no usable lifetime after the %s NotBefore backdate; choose a profile whose full signed validity includes this clock-skew allowance plus time for deployment and automatic renewal; preview again before authorizing issuance; nothing was queued", name, maximum, skew))
		refusal.ext = map[string]any{"retryable": false, "recovery_required": "new_issuance_request"}
		return refusal
	}
	return nil
}

// renewalHeadStart is how long a new certificate may take from its request to the
// endpoint that serves it: the host's agent asks, the certificate authority signs, the
// service is tested and reloaded.
const renewalHeadStart = 30 * time.Second

// minBackdateSkew is the least lifecycle.not_before_skew that the configuration accepts.
const minBackdateSkew = 30 * time.Second

// shortestRenewableLifetime is the shortest signed lifetime that renews without a gap when each
// certificate starts backdate in the past.
func shortestRenewableLifetime(backdate time.Duration) time.Duration {
	return max(3*renewalHeadStart, (backdate+renewalHeadStart)*3/2)
}

// profileLifetimeWarnings tells the author of a profile when no destination can use its certificates:
// the endpoint binding refuses a profile whose lifetime is shorter than this, so the author hears it
// when the profile is saved and not when the first site is set up. A profile for an outside CA is not
// judged, because that CA decides the backdate.
func profileLifetimeWarnings(spec json.RawMessage) []string {
	var p profile.CertificateProfile
	if json.Unmarshal(spec, &p) != nil || p.MaxValidity <= 0 {
		return nil
	}
	backdate := crypto.IssuanceBackdateSkew()
	shortest := shortestRenewableLifetime(backdate)
	if maximum := time.Duration(p.MaxValidity); maximum < shortest {
		return []string{fmt.Sprintf(
			"No destination can use this profile: its certificates live at most %s, and a destination needs at least %s. trstctl renews in the last third of the lifetime, and each certificate starts %s in the past (lifecycle.not_before_skew). Raise max_validity, or lower that setting.",
			maximum, shortest, backdate)}
	}
	return nil
}

// validateUnattendedRenewalLifetime refuses a profile whose certificates cannot be
// renewed without a gap. A renewal starts in the last third of the signed lifetime, and
// the backdate is part of that lifetime: below one and a half times both together, each
// certificate would be due before it is a moment old, or too late to be replaced in time.
func validateUnattendedRenewalLifetime(name string, maximum time.Duration, issuerSource string) error {
	backdate := time.Duration(0)
	if issuerSource == endpointIssuerPlatform || issuerSource == endpointIssuerPrivate {
		backdate = crypto.IssuanceBackdateSkew()
	}
	shortest := shortestRenewableLifetime(backdate)
	if maximum <= 0 || maximum >= shortest {
		return nil
	}
	remedy := fmt.Sprintf("use at least %s", shortest)
	if backdate > minBackdateSkew {
		remedy += fmt.Sprintf(", or lower lifecycle.not_before_skew (TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW, now %s, least %s) and restart", backdate, minBackdateSkew)
	}
	refusal := errStatus(http.StatusUnprocessableEntity, fmt.Sprintf(
		"certificate profile %q allows a lifetime of %s, too short to renew without a gap: trstctl renews in the last third of the signed lifetime, which starts %s in the past; %s; nothing was queued", name, maximum, backdate, remedy))
	refusal.ext = map[string]any{"retryable": false, "recovery_required": "new_issuance_request"}
	return refusal
}

// validateIdentityProfileLifetime checks the parts of the eventual signing
// request that are already known before a lifecycle event is appended. The
// worker still validates the final CSR, but an ACME-only or name-constrained
// profile must not leave an identity claiming to be issued with no certificate.
func (a *API) validateIdentityProfileLifetime(ctx context.Context, tenantID string, identity store.Identity, requirement orchestrator.ProfileApprovalRequirement, transitionCSR string) error {
	if identity.Kind != store.KindX509Certificate && identity.Kind != "x509" {
		return nil
	}
	if err := orchestrator.ValidatePreparedIssuanceProfile(identity, requirement.IssuanceBinding()); err != nil {
		return lifecyclePreviewAPIError(err)
	}
	if requirement.ProfileName == "" {
		return nil
	}
	var attrs map[string]json.RawMessage
	if len(identity.Attributes) > 0 {
		if err := json.Unmarshal(identity.Attributes, &attrs); err != nil {
			return err
		}
	}
	source := endpointIssuerPlatform
	if raw, ok := attrs["issuing_authority_source"]; ok {
		if err := json.Unmarshal(raw, &source); err != nil {
			return errStatus(http.StatusUnprocessableEntity, "identity issuing authority source is invalid; no CA was substituted and nothing was queued")
		}
		source = strings.TrimSpace(source)
	}
	record, err := a.store.GetProfileVersion(ctx, tenantID, requirement.ProfileName, requirement.ProfileVersion)
	if err != nil {
		return err
	}
	if record.ID != requirement.ProfileID || store.ProfileSpecDigest(record.Spec) != requirement.ProfileSpecDigest {
		return errStatus(http.StatusConflict, "certificate profile changed during review; preview again")
	}
	var policy profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &policy); err != nil {
		return err
	}
	policy.Name, policy.Version = record.Name, record.Version
	if err := validateProfileSigningLifetime(record.Name, time.Duration(requirement.EffectiveTTLSeconds)*time.Second, source); err != nil {
		return err
	}
	// The orchestrator's admission check is the one the mint repeats: protocol,
	// lifetime, names, key algorithm and size, and usages, from the CSR of the
	// transition or the one stored with the identity.
	if err := a.orch.IssuanceAdmissionRefusal(ctx, tenantID, identity, transitionCSR, requirement.IssuanceBinding()); err != nil {
		if errors.Is(err, orchestrator.ErrIssuanceProfileRefused) {
			return fmt.Errorf("%w; no identity transition or CA issuance was queued", err)
		}
		return err
	}
	return nil
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

var errProtocolProfileBinding = errors.New("server: bind an active certificate profile with ca.default_profile")

// unboundProtocolProfile is only for the ordinary X.509 enrollment mounts
// when neither the mount nor a verified enrollment policy supplied a name.
// A blank installation uses its platform policy. Once profiles exist, never
// choose by sort order or let fields in the CSR choose the applicable policy.
func unboundProtocolProfile(ctx context.Context, st *store.Store, tenantID, protocol string) (store.ProfileRecord, error) {
	switch protocol {
	case "est", "cmp", "scep", "acme":
	default:
		return store.ProfileRecord{}, nil
	}
	if st == nil {
		return store.ProfileRecord{}, errors.New("server: enrollment profile store unavailable")
	}
	active, err := st.EnrollmentProfileCandidates(ctx, tenantID)
	if err != nil {
		return store.ProfileRecord{}, err
	}
	switch len(active) {
	case 0:
		return store.ProfileRecord{}, nil
	case 1:
		rec := active[0]
		var spec profile.CertificateProfile
		if err := json.Unmarshal(rec.Spec, &spec); err != nil {
			return rec, fmt.Errorf("server: decode tenant profile %q: %w", rec.Name, err)
		}
		// Adding a profile may restrict the local signer. Sending a CSR to
		// a different issuer or selecting a challenge policy must be explicit.
		if spec.ManagedCAID != "" {
			return rec, fmt.Errorf("%w before routing to a managed authority", errProtocolProfileBinding)
		}
		if strings.TrimSpace(spec.UpstreamExternalCA) != "" {
			return rec, fmt.Errorf("%w before routing to an external issuer", errProtocolProfileBinding)
		}
		if spec.RequiresApproval {
			return rec, fmt.Errorf("%w: profile requires an exact approval intent", errProtocolProfileBinding)
		}
		if protocol == "acme" && (spec.ACMEAuthMode == profile.ACMEAuthModeTrustAuthenticated || spec.ACMEDeviceAttestation.Enabled) {
			return rec, fmt.Errorf("%w before using profile-specific ACME authorization", errProtocolProfileBinding)
		}
		return rec, nil
	default:
		return store.ProfileRecord{}, fmt.Errorf("%w: multiple active tenant profiles", errProtocolProfileBinding)
	}
}

// An unbound order uses the same sole active profile as the signer. When
// there is no profile, the managed zone must itself explicitly allow this
// wildcard. An unconstrained domain is never an opt-in.
func (s *Server) unboundACMEWildcardAllowed(ctx context.Context, tenantID, domain string) (bool, error) {
	rec, err := unboundProtocolProfile(ctx, s.store, tenantID, "acme")
	if errors.Is(err, errProtocolProfileBinding) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if rec.Name != "" {
		var spec profile.CertificateProfile
		if err := json.Unmarshal(rec.Spec, &spec); err != nil {
			return false, err
		}
		return spec.AllowWildcards, nil
	}
	if s.acmeDNS01 == nil {
		return false, nil
	}
	methods, constrained, err := s.acmeDNS01.AllowedMethods(ctx, tenantID, domain)
	if err != nil {
		return false, err
	}
	return constrained && (slices.Contains(methods, acme.ChallengeDNS01) || slices.Contains(methods, acme.ChallengeDNSPersist01)), nil
}

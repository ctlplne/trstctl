// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

// acmeDeviceAttestationProfiles adapts the existing active-profile read model
// into ACME's narrow policy seam. GetActiveProfile runs under Store.WithTenant,
// so the trust roots and identifier allowlist cannot cross an RLS boundary.
type acmeDeviceAttestationProfiles struct {
	store       *store.Store
	profileName string
}

// acmeActiveCertificateProfile gives the public ACME listener the same active
// profile version that protocol issuance enforces. The tenant-scoped store read
// is repeated per order so changing the active version takes effect at once.
type acmeActiveCertificateProfile struct {
	store       *store.Store
	tenantID    string
	profileName string
}

func (p acmeActiveCertificateProfile) Resolve(ctx context.Context) (profile.CertificateProfile, error) {
	if p.store == nil || p.tenantID == "" || p.profileName == "" {
		return profile.CertificateProfile{}, fmt.Errorf("ACME active profile binding is unavailable")
	}
	record, err := p.store.GetActiveProfile(ctx, p.tenantID, p.profileName)
	if err != nil {
		return profile.CertificateProfile{}, fmt.Errorf("load ACME active profile %q: %w", p.profileName, err)
	}
	var certificateProfile profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &certificateProfile); err != nil {
		return profile.CertificateProfile{}, fmt.Errorf("decode ACME active profile %q: %w", p.profileName, err)
	}
	if err := certificateProfile.ValidateDefinition(); err != nil {
		return profile.CertificateProfile{}, fmt.Errorf("validate ACME active profile %q: %w", p.profileName, err)
	}
	return certificateProfile, nil
}

// acmeNamedCertificateProfile resolves any active tenant profile by name for
// per-credential and client-requested ACME profile selection (A55/A56).
type acmeNamedCertificateProfile struct {
	store    *store.Store
	tenantID string
}

func (p acmeNamedCertificateProfile) Resolve(ctx context.Context, name string) (profile.CertificateProfile, error) {
	return acmeActiveCertificateProfile{store: p.store, tenantID: p.tenantID, profileName: name}.Resolve(ctx)
}

func (p acmeDeviceAttestationProfiles) DeviceAttestationPolicy(
	ctx context.Context,
	tenantID, profileName, identifier string,
) (acme.DeviceAttestationPolicy, bool, error) {
	if profileName == "" {
		profileName = p.profileName
	}
	if p.store == nil || profileName == "" {
		return acme.DeviceAttestationPolicy{}, false, nil
	}
	record, err := p.store.GetActiveProfile(ctx, tenantID, profileName)
	if err != nil {
		if store.IsNotFound(err) {
			return acme.DeviceAttestationPolicy{}, false, nil
		}
		return acme.DeviceAttestationPolicy{}, false, fmt.Errorf("load active profile %q: %w", profileName, err)
	}
	var certificateProfile profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &certificateProfile); err != nil {
		return acme.DeviceAttestationPolicy{}, false, fmt.Errorf("decode active profile %q: %w", profileName, err)
	}
	if err := certificateProfile.ValidateDefinition(); err != nil {
		return acme.DeviceAttestationPolicy{}, false, fmt.Errorf("validate active profile %q: %w", profileName, err)
	}
	policy := certificateProfile.ACMEDeviceAttestation
	if !policy.Enabled || policy.Format != "tpm" || !policy.AllowsIdentifier(identifier) {
		return acme.DeviceAttestationPolicy{}, false, nil
	}
	roots := make([][]byte, 0, len(policy.AttestationRootsPEM))
	for _, root := range policy.AttestationRootsPEM {
		roots = append(roots, []byte(root))
	}
	names := make(map[string][]string, len(policy.AttestationCertificateNames))
	for digest, allowed := range policy.AttestationCertificateNames {
		names[digest] = append([]string(nil), allowed...)
	}
	return acme.DeviceAttestationPolicy{
		TrustedRootsPEM:             roots,
		AllowedAlgorithms:           append([]int64(nil), policy.AllowedAlgorithms...),
		MaxAge:                      time.Duration(policy.MaxAge),
		AttestationCertificateNames: names,
	}, true, nil
}

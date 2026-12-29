// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"fmt"
	"slices"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// CertificateNames are the names on a certificate. A job takes them from its bytes, so they
// count here too: the record can hold what a scan or a host said about it.
func CertificateNames(c store.Certificate) profile.AskedNames {
	if info, err := certinfo.Inspect(c.CertificateDER); len(c.CertificateDER) > 0 && err == nil {
		return profile.AskedFromNames(info.Names()...)
	}
	return profile.AskedFromNames(c.SANs...)
}

// HoldsNames reports whether the identity has every one of these names already: a certificate
// that was issued for it, and for no other identity, carries them all. also holds the IDs of
// certificates that count in any state, such as the one that a job replaces.
//
// A certificate can look as if it was issued for two identities: a request key is free again
// after some days, and somebody can send the key of an old request for an identity of their own.
func HoldsNames(ctx context.Context, st *store.Store, tenantID, identityID string, names profile.AskedNames, also ...string) (bool, error) {
	issued, err := st.CertificatesIssuedForIdentity(ctx, tenantID, identityID, also...)
	if err != nil {
		return false, err
	}
	for _, c := range issued {
		if !names.Within(CertificateNames(c)) {
			continue
		}
		if other, err := st.CertificateBoundToAnotherIdentity(ctx, tenantID, identityID, c.Fingerprint); err != nil || !other {
			return err == nil, err
		}
	}
	return false, nil
}

// CertificatesToRenew lists the certificates that the next renewal of an identity replaces.
// The command that asks for a renewal and the worker that prepares it both read them here: a
// renewal asks again for every name of the certificate that it replaces.
//
// Owner plus DNS name is a compatibility fallback, not an identity key: retained estates can
// contain several endpoints with both. A certificate with further names that it finds counts
// unless the records tie it to another identity and not to this one. That they tie it to
// nobody is no reason to end a renewal: a finished job, often the only record of a renewal
// that ran by itself, stays for a day. Which names need a second person is asked elsewhere.
func CertificatesToRenew(ctx context.Context, st *store.Store, tenantID string, ident store.Identity) ([]store.Certificate, error) {
	one := func(what, fingerprint string) ([]store.Certificate, error) {
		certificate, err := st.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
		if err != nil {
			return nil, fmt.Errorf("orchestrator: load the %s certificate of identity %s: %w", what, ident.ID, err)
		}
		return []store.Certificate{certificate}, nil
	}
	// What was installed and never confirmed is what the host has, expired or not.
	unconfirmed, err := st.ListUnconfirmedInstallations(ctx, tenantID, []string{ident.ID}, 1)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: resolve the installed certificate of identity %s: %w", ident.ID, err)
	}
	if len(unconfirmed) > 0 {
		return one("installed", unconfirmed[0].Fingerprint)
	}
	// A certificate that waits to be delivered is the one that the next renewal replaces.
	waiting, isWaiting, err := st.IdentityWaitingDelivery(ctx, tenantID, ident.ID)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: resolve the waiting delivery of identity %s: %w", ident.ID, err)
	}
	if isWaiting {
		return one("waiting", waiting.Fingerprint)
	}
	deployed, isDeployed, err := st.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, ident.ID)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: resolve the deployed certificate of identity %s: %w", ident.ID, err)
	}
	if isDeployed {
		return one("deployed", deployed)
	}
	// A revoked certificate that the endpoint still serves is the one to replace:
	// it says which host, issuer and names the next one is for.
	revoked, isServed, err := st.RevokedButServedCertificate(ctx, tenantID, ident.ID)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: resolve the revoked certificate in service for identity %s: %w", ident.ID, err)
	}
	if isServed {
		return []store.Certificate{revoked}, nil
	}
	issued, err := st.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, ident.OwnerID, ident.Name)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: find the issued certificates of identity %s: %w", ident.ID, err)
	}
	own := profile.AskedFromNames(ident.Name)
	var further []string
	for _, c := range issued {
		if !CertificateNames(c).Within(own) {
			further = append(further, c.ID)
		}
	}
	if len(further) == 0 {
		return issued, nil
	}
	mine, err := st.CertificatesIssuedForIdentity(ctx, tenantID, ident.ID, further...)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: find the certificates issued for identity %s: %w", ident.ID, err)
	}
	out := issued[:0]
	for _, c := range issued {
		if slices.Contains(further, c.ID) && !slices.ContainsFunc(mine, func(m store.Certificate) bool { return m.ID == c.ID }) {
			if another, err := st.CertificateBoundToAnotherIdentity(ctx, tenantID, ident.ID, c.Fingerprint); err != nil {
				return nil, fmt.Errorf("orchestrator: find whose certificate %s is: %w", c.ID, err)
			} else if another {
				continue
			}
		}
		out = append(out, c)
	}
	return out, nil
}

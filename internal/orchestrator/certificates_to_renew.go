// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"fmt"

	"trstctl.com/trstctl/internal/store"
)

// CertificatesToRenew lists the certificates that the next renewal of an identity replaces.
// The command that asks for a renewal and the worker that prepares it both read them here: a
// renewal asks again for every name of the certificate that it replaces.
//
// Owner plus DNS name is a compatibility fallback, not an identity key: retained estates can
// contain several endpoints with both.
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
	return issued, nil
}

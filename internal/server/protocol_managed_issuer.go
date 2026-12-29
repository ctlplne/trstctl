// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// The zero route keeps the platform issuer. A managed UUID and an
// external registry name are separate namespaces, even if the strings match.
type enrollmentRoute struct{ external, managed string }
type admittedEnrollmentRoute struct{}

func enrollmentRouteFor(p profile.CertificateProfile) (enrollmentRoute, error) {
	if p.ManagedCAID != "" {
		if err := p.ValidateDefinition(); err != nil {
			return enrollmentRoute{}, err
		}
	}
	return enrollmentRoute{external: strings.TrimSpace(p.UpstreamExternalCA), managed: p.ManagedCAID}, nil
}

func (p *protocolIssuer) profileRoute(ctx context.Context, tenantID, selectedProfile string) (enrollmentRoute, error) {
	if selectedProfile == "" || p.store == nil {
		return enrollmentRoute{}, nil
	}
	rec, err := p.store.GetActiveProfile(ctx, tenantID, selectedProfile)
	if err != nil {
		if store.IsNotFound(err) {
			return enrollmentRoute{}, nil
		}
		return enrollmentRoute{}, err
	}
	var prof profile.CertificateProfile
	if err := json.Unmarshal(rec.Spec, &prof); err != nil {
		return enrollmentRoute{}, fmt.Errorf("server: decode profile %q: %w", selectedProfile, err)
	}
	return enrollmentRouteFor(prof)
}

// errEnrollmentAuthorityUnavailable is a managed CA that cannot sign now: revoked, retired,
// expired or without a key. A read that failed is another error and says nothing about the CA.
var errEnrollmentAuthorityUnavailable = errors.New("server: selected managed enrollment authority is unavailable")

func (p *protocolIssuer) enrollmentAuthority(ctx context.Context, tenantID, id string) (store.CAAuthority, error) {
	if p.store == nil || p.hierarchy == nil {
		return store.CAAuthority{}, api.ErrCAHierarchyUnavailable
	}
	ca, err := p.store.GetCAAuthority(ctx, tenantID, id)
	if err != nil {
		return store.CAAuthority{}, err
	}
	if ca.Status != "active" || ca.SignerHandle == "" || ca.NotAfter == nil || !time.Now().Before(*ca.NotAfter) {
		return store.CAAuthority{}, errEnrollmentAuthorityUnavailable
	}
	return ca, nil
}

// Replays use the same chain and responder as a fresh enrollment. Verify
// the leaf before returning anything to the client, including a cached result.
func (p *protocolIssuer) managedEnrollmentResponse(ctx context.Context, tenantID, id string, leaf []byte) ([]byte, []byte, error) {
	ca, err := p.enrollmentAuthority(ctx, tenantID, id)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := firstCertDER(ca.CertificatePEM)
	if err != nil {
		return nil, nil, err
	}
	if err := crypto.VerifyLeafSignedByCA(leaf, issuer); err != nil {
		return nil, nil, fmt.Errorf("server: selected managed authority did not sign the enrollment: %w", err)
	}
	service, err := p.managedStatus(ctx, tenantID, id, true)
	if err != nil {
		return nil, nil, err
	}
	if err := service.ensureCRL(ctx, tenantID); err != nil {
		return nil, nil, err
	}
	return leaf, []byte(ca.CertificatePEM), nil
}

// EST's client trust download follows the explicitly bound profile. An
// operator may activate a new revision after the server has started.
func (p *protocolIssuer) estCAChain(ctx context.Context, tenantID string, platform []byte) ([][]byte, error) {
	chain, err := p.managedEnrollmentChain(ctx, tenantID)
	if err != nil || len(chain) != 0 {
		return chain, err
	}
	return [][]byte{platform}, nil
}

func (p *protocolIssuer) managedEnrollmentChain(ctx context.Context, tenantID string) ([][]byte, error) {
	route, err := p.profileRoute(ctx, tenantID, p.defaultProfile)
	if err != nil || route.managed == "" {
		return nil, err
	}
	ca, err := p.enrollmentAuthority(ctx, tenantID, route.managed)
	if err != nil {
		return nil, err
	}
	var chain [][]byte
	for rest := bytes.TrimSpace([]byte(ca.CertificatePEM)); len(rest) > 0; {
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("server: invalid managed issuer certificate chain")
		}
		chain = append(chain, block.Bytes)
		rest = bytes.TrimSpace(remaining)
	}
	if len(chain) == 0 {
		return nil, errors.New("server: empty managed issuer certificate chain")
	}
	return chain, nil
}

// A returning device must still be on its original managed issuer. Verify
// that exact tenant, authority, issuance and leaf before checking standing.
func (s *Server) managedRenewalAuthority(ctx context.Context, row store.Certificate, route enrollmentRoute) (string, error) {
	if route.managed == "" || !managedEnrollmentReceipt(row) {
		return "", errors.New("server: the enrollment issuer changed")
	}
	if _, err := s.newProtocolIssuer().enrollmentAuthority(ctx, row.TenantID, route.managed); err != nil {
		return "", err
	}
	id, err := s.managedEnrollmentOrigin(ctx, row)
	if err != nil || id != route.managed {
		return "", errors.New("server: client was not enrolled by the selected managed authority")
	}
	return id, nil
}

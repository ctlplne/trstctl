// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/protocols/cmp"
	"trstctl.com/trstctl/internal/store"
)

// cmpQualificationSource reads the served mount and its active tenant policy.
// It deliberately closes over the Server because the API
// is assembled before protocol mounts are built; requests cannot arrive until
// Build finishes and s.protocols contains the final mount generation.
type cmpQualificationSource struct {
	server        *Server
	configured    bool
	configuredFor string
	allowRA       bool
}

func newCMPQualificationSource(s *Server, protocols config.Protocols, tenantFallback string) cmpQualificationSource {
	return cmpQualificationSource{
		server:        s,
		configured:    protocols.CMP.Enabled,
		configuredFor: firstNonEmpty(protocols.CMP.TenantID, tenantFallback),
		allowRA:       protocols.CMPAllowRAEnrollment,
	}
}

func (s *Server) appendCMPQualificationOption(d Deps, options *[]api.Option) {
	source := newCMPQualificationSource(s, d.Protocols, d.ProtocolTenant)
	*options = append(*options, api.WithCMPQualificationPosture(source.read))
}

func (s *Server) buildServedCMP(cfg config.Protocols, tenantFallback string, issuer *protocolIssuer, pool *bulkhead.Pool, sp *servedProtocols) error {
	sp.cmpTenant = firstNonEmpty(cfg.CMP.TenantID, tenantFallback)
	// CMP's protection identity travels in the message's own extraCerts, so it
	// authenticates nothing until it chains to an operator-configured anchor.
	// Unset anchors leave the mount refusing to enroll (fail closed).
	cmpAnchors, err := loadCMPClientTrustAnchors(cfg.CMPClientTrustAnchorFile)
	if err != nil {
		return err
	}
	ra := s.protoRA
	sp.cmp = cmp.New(cmp.Config{
		ProfileName:  issuer.defaultProfile,
		RefusalCause: protocolRefusalCause,
		Enroller:     enrollerAdapter{tenantID: sp.cmpTenant, issuer: issuer},
		ResponseIdentity: func() ([]byte, crypto.DigestSigner) {
			id := ra.Identity()
			if id == nil {
				return nil, nil
			}
			return id.CMPSignCertDER, id.cmpSigner
		},
		Pool:                  pool,
		Log:                   s.log,
		ClientTrustAnchorsDER: cmpAnchors,
		// H1/V22: third-party enrollment is an explicit deployment opt-in;
		// the default binds every CSR to the authenticated protection identity.
		AllowRAEnrollment: cfg.CMPAllowRAEnrollment,
		// Algorithms the core parser cannot check route through the same
		// licensed verifier seam EST uses; protection stays core-verified.
		CSRVerifier:  issuer.verifyCSR,
		CSRInspector: issuer.inspectCSRInfo,
		CheckProtectionCertificate: func(ctx context.Context, req *crypto.CMPRequest) (context.Context, error) {
			route, err := issuer.profileRoute(ctx, sp.cmpTenant, issuer.defaultProfile)
			if err != nil {
				return nil, err
			}
			if err := s.checkCMPProtectionCertificate(ctx, sp.cmpTenant, req, cfg.CMPClientCRLFile, cfg.CMPRenewalEnrollmentProtocols, route); err != nil {
				return nil, err
			}
			return context.WithValue(ctx, admittedEnrollmentRoute{}, route), nil
		},
		FailureDiagnosis: func(requestCtx context.Context, diagnosis enrollmentdiag.Diagnosis) {
			if s.api == nil {
				return
			}
			if err := s.api.RecordEnrollmentDiagnosis(requestCtx, sp.cmpTenant, diagnosis); err != nil && s.logger != nil {
				s.logger.Warn("enrollment diagnosis persistence failed", slog.String("protocol", string(diagnosis.Protocol)), slog.String("error", err.Error()))
			}
		},
	})
	sp.cmpClientTrustAnchorCount = len(cmpAnchors)
	sp.cmpBulkheadReady = pool != nil
	sp.names = append(sp.names, "cmp")
	return nil
}

// checkCMPProtectionCertificate reads the same tenant-scoped issuance and
// pending-revocation state that backs the served OCSP responder. A certificate
// signed by our CA cannot authenticate CMP once its serial is revoked, pending
// revocation, or unknown to this tenant. Other trust anchors need their own
// revocation authority; this check never mistakes them for a platform leaf.
//
// A locally issued leaf also has to come from an enrollment path the operator allows
// to renew through CMP (C0127), CMP alone unless configured: its inventory row
// must match and name that path, as the EST mutual-TLS gate requires. So a
// just-in-time, broker, attested, ACME or REST-issued certificate cannot be
// exchanged for a CMP certificate that then renews itself.
func (s *Server) checkCMPProtectionCertificate(ctx context.Context, tenantID string, req *crypto.CMPRequest, externalCRLFile string, renewalProtocols []string, route enrollmentRoute) error {
	if tenantID == "" || req == nil || len(req.ProtectionCertificateDER) == 0 || s.store == nil {
		return errors.New("server: CMP protection identity has no tenant, certificate, or standing store")
	}
	// The CMP parser has already verified the operator-configured trust
	// anchor. A private issuer selection never installs another trusted key.
	info, err := certinfo.Inspect(req.ProtectionCertificateDER)
	if err != nil {
		return fmt.Errorf("server: inspect CMP protection identity: %w", err)
	}
	row, err := s.store.GetCertificateByFingerprint(ctx, tenantID, info.SHA256Fingerprint)
	if err != nil && !store.IsNotFound(err) {
		return fmt.Errorf("server: read CMP protection inventory: %w", err)
	}
	managed := err == nil && managedEnrollmentReceipt(row)
	if managed || crypto.VerifyLeafSignedByCA(req.ProtectionCertificateDER, s.caCertDER) == nil {
		if err != nil {
			return fmt.Errorf("server: CMP protection identity is not in the mount's inventory: %w", err)
		}
		caID := IssuingCAID()
		if managed {
			caID, err = s.managedRenewalAuthority(ctx, row, route)
			if err != nil {
				return err
			}
		}
		standing, _, err := issuedCertStatus(ctx, s.store, tenantID, caID, info.SerialNumber)
		if err != nil {
			return fmt.Errorf("server: read CMP protection identity standing: %w", err)
		}
		if standing != issuedCertGood {
			return errors.New("server: CMP protection identity is not in good standing")
		}
		if !strings.EqualFold(row.Serial, info.SerialNumber) || row.Status == "revoked" {
			return errors.New("server: CMP protection identity's inventory row does not match or is revoked")
		}
		issuedBy := row.EnrollmentProtocol
		if issuedBy == "" {
			if issuedBy, err = s.ledgerMintProtocol(ctx, tenantID, caID, info); err != nil {
				return fmt.Errorf("server: read CMP protection identity's issuance record: %w", err)
			}
		}
		if len(renewalProtocols) == 0 {
			renewalProtocols = []string{"cmp"}
		}
		if issuedBy == "" || !slices.Contains(renewalProtocols, issuedBy) {
			return cmp.ErrRenewalPathDenied
		}
		return nil
	}
	if len(req.ProtectionChainDER) == 1 {
		// This exact certificate is an operator-pinned trust anchor, rather
		// than a leaf whose CA can revoke it. Removing the pin and reloading
		// the mount removes its authority.
		return nil
	}
	crls, err := loadCMPClientCRLs(externalCRLFile)
	if err != nil {
		return err
	}
	return crypto.VerifyCMPProtectionCRLs(req.ProtectionChainDER, crls, time.Now().UTC())
}

// loadCMPClientCRLs rereads an operator-owned local bundle on each request so
// replacing it atomically updates revocation decisions without a process
// restart. A missing, oversized, malformed, or empty bundle refuses issuance.
func loadCMPClientCRLs(path string) ([][]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("server: external CMP client CAs need a current CRL bundle")
	}
	f, err := os.Open(path) // #nosec G304 -- operator-configured local public CRL path, not request input; read bounded below (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("server: open CMP client CRL bundle: %w", err)
	}
	defer func() { _ = f.Close() }()
	const maxCRLBundleBytes = 2 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxCRLBundleBytes+1))
	if err != nil || len(data) > maxCRLBundleBytes {
		return nil, errors.New("server: CMP client CRL bundle is unreadable or too large")
	}
	var crls [][]byte
	for len(bytes.TrimSpace(data)) > 0 {
		data = bytes.TrimSpace(data)
		if !bytes.HasPrefix(data, []byte("-----BEGIN X509 CRL-----")) {
			return nil, errors.New("server: CMP client CRL bundle has non-PEM content")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 || len(crls) >= 32 {
			return nil, errors.New("server: CMP client CRL bundle is malformed")
		}
		crls = append(crls, block.Bytes)
		data = rest
	}
	if len(crls) == 0 {
		return nil, errors.New("server: CMP client CRL bundle is empty")
	}
	return crls, nil
}

func (source cmpQualificationSource) read(ctx context.Context, tenantID string) api.CMPRuntimePosture {
	posture := api.CMPRuntimePosture{Endpoint: "/cmp", ProfileName: "default", BindingMode: "subject-bound"}
	if tenantID == "" || !source.configured || source.configuredFor != tenantID || source.server == nil {
		return posture
	}
	served := source.server.protocols
	if served != nil && served.cmpTenant != "" && served.cmpTenant != tenantID {
		return posture
	}
	posture.Configured, posture.TenantBound = true, true
	if source.allowRA {
		posture.BindingMode = "registration-authority"
	}
	if served == nil || served.cmp == nil {
		return posture
	}
	posture.Served = true
	posture.RATransportReady = source.server.protoRA.Identity() != nil
	posture.ClientTrustAnchorCount = served.cmpClientTrustAnchorCount
	posture.IssuingPathReady = source.server.caSigner != nil && len(source.server.caCertDER) > 0 && source.server.orch != nil && source.server.idem != nil
	posture.BulkheadReady = served.cmpBulkheadReady
	source.server.checkCMPProfile(ctx, tenantID, &posture)
	return posture
}

// The mounted signer does not prove that today's certificate profile permits
// CMP. Read the same tenant and version selection as enforceRoutedProfile.
// Do not invoke the signing gate here: it records an audit decision for a CSR.
func (s *Server) checkCMPProfile(ctx context.Context, tenantID string, posture *api.CMPRuntimePosture) {
	if s.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var rec store.ProfileRecord
	var err error
	if s.defaultProfile == "" {
		rec, err = unboundProtocolProfile(ctx, s.store, tenantID, "cmp")
		if errors.Is(err, errProtocolProfileBinding) {
			posture.ProfileIssue = api.CMPProfileUnbound
			return
		}
		if err == nil && rec.Name == "" {
			s.checkCMPPlatformNames(ctx, tenantID, posture)
			return
		}
	} else {
		posture.ProfileName = s.defaultProfile
		rec, err = s.store.GetActiveProfile(ctx, tenantID, s.defaultProfile)
		if store.IsNotFound(err) {
			posture.ProfileIssue = api.CMPProfileInactive
			return
		}
	}
	if err != nil {
		return
	}
	posture.ProfileName = rec.Name
	var spec profile.CertificateProfile
	if json.Unmarshal(rec.Spec, &spec) != nil || spec.ValidateDefinition() != nil {
		return
	}
	if len(spec.AllowedProtocols) > 0 && !slices.Contains(spec.AllowedProtocols, "cmp") {
		posture.ProfileIssue = api.CMPProfileIncompatible
		return
	}
	if spec.RequiresApproval {
		posture.ProfileIssue = api.CMPProfileApproval
		return
	}
	if spec.ManagedCAID != "" {
		if _, err := s.newProtocolIssuer().enrollmentAuthority(ctx, tenantID, spec.ManagedCAID); err != nil {
			posture.ProfileIssue = api.CMPProfileIssuer
			return
		}
	}
	if strings.TrimSpace(spec.UpstreamExternalCA) != "" && s.protocolUpstream() == nil {
		posture.ProfileIssue = api.CMPProfileIssuer
		return
	}
	if spec.ManagedCAID == "" && strings.TrimSpace(spec.UpstreamExternalCA) == "" {
		s.checkCMPPlatformNames(ctx, tenantID, posture)
		return
	}
	posture.ProfileReady = true
}

// Match admitPlatformCSR without asking a client for a request. A shared
// platform CA can only sign within an operator-assigned DNS namespace.
func (s *Server) checkCMPPlatformNames(ctx context.Context, tenantID string, posture *api.CMPRuntimePosture) {
	count, err := s.store.TenantCountUpToTwo(ctx)
	if err != nil || count == 0 {
		return
	}
	if (count > 1 || len(s.tenantDNSNamespaces) != 0) && len(s.tenantDNSNamespaces[tenantID]) == 0 {
		posture.ProfileIssue = api.CMPProfileNamespace
		return
	}
	posture.ProfileReady = true
}

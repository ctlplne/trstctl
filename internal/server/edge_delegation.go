// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/deviceattest"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// Constrained edge sub-CA service (epic B6).
//
// B6 is the one deliberate exception to "signing lives only in the isolated
// signer": a host with no path to the brain issues leaves locally under a
// delegated CA. This service is the brain's half of the bargain, and every
// method here is a bound on the exception:
//
//   - the delegated CA is minted BY the central isolated signer (the parent
//     CA's key never leaves it), name-constrained to exactly the identifiers
//     the segment's policy declared, path-length zero, short-lived;
//   - minting is per-segment OPT-IN (no policy row means OFF) and
//     attestation-gated and custody-policy-bound: TPM2 requires same-key proof;
//     PKCS#11/software exceptions require an explicit segment allowlist and
//     carry weaker, honest assurance labels;
//   - the delegation is revocable from the brain, and because its certificate
//     joins the parent CA's issued ledger, OCSP and the CRL answer for it;
//   - local issuances reconcile back on reconnect, re-verified here, and a
//     leaf outside the delegation's constraints is recorded AS A VIOLATION —
//     visible, never silently dropped and never silently accepted.

type edgeDelegationService struct {
	store     *store.Store
	orch      *orchestrator.Orchestrator
	signer    SignerProvider
	signAuthz signing.SignTokenProvider
	// hsmCustody is Deps.OfflineHSMCustody.
	hsmCustody func() bool

	mu      sync.Mutex
	signers map[string]*signing.RemoteSigner
}

func (s *Server) buildEdgeDelegationService(d Deps, orch *orchestrator.Orchestrator) *edgeDelegationService {
	if d.Store == nil || orch == nil || d.Signer == nil || d.Signer.Client() == nil || s.signAuthz == nil {
		return nil
	}
	return &edgeDelegationService{
		store: d.Store, orch: orch, signer: d.Signer, signAuthz: s.signAuthz,
		hsmCustody: d.OfflineHSMCustody,
		signers:    map[string]*signing.RemoteSigner{},
	}
}

func (s *edgeDelegationService) SetSegmentPolicy(ctx context.Context, tenantID string, req api.EdgeSegmentPolicyRequest) (api.EdgeSegmentPolicy, error) {
	segmentID := strings.TrimSpace(req.SegmentID)
	if segmentID == "" {
		return api.EdgeSegmentPolicy{}, fmt.Errorf("%w: segment_id is required", api.ErrEdgeDelegationInvalid)
	}
	if _, err := s.segmentName(ctx, tenantID, segmentID); err != nil {
		return api.EdgeSegmentPolicy{}, err
	}
	allowedProviders, err := normalizeEdgeAllowedKeyProviders(req.AllowedKeyProviders)
	if err != nil {
		return api.EdgeSegmentPolicy{}, fmt.Errorf("%w: %v", api.ErrEdgeDelegationInvalid, err)
	}
	if req.Enabled {
		// Enabling IS the declaration. A segment enabled without attestation
		// roots would admit any key that asks; one without identifiers would
		// mint an unconstrained CA, which the crypto layer refuses anyway —
		// refuse both here, where the operator can fix the declaration.
		if len(req.AttestationRootsPEM) == 0 {
			return api.EdgeSegmentPolicy{}, fmt.Errorf(
				"%w: enabling edge delegation requires at least one TPM attestation root; "+
					"without one, any key that asks would be vouched for", api.ErrEdgeDelegationInvalid)
		}
		if err := validateEdgePEMRoots("attestation root", req.AttestationRootsPEM); err != nil {
			return api.EdgeSegmentPolicy{}, err
		}
		if len(req.PermittedDNSDomains) == 0 {
			return api.EdgeSegmentPolicy{}, fmt.Errorf(
				"%w: enabling edge delegation requires the segment's permitted DNS domains; "+
					"they become the name constraints of every delegation minted for it", api.ErrEdgeDelegationInvalid)
		}
	}
	if err := validateEdgeTokenRoots("pkcs11_attestation_roots_pem", req.PKCS11AttestationRootsPEM); err != nil {
		return api.EdgeSegmentPolicy{}, err
	}
	if req.RequirePKCS11Attestation && len(req.PKCS11AttestationRootsPEM) == 0 {
		return api.EdgeSegmentPolicy{}, fmt.Errorf("%w: require_pkcs11_attestation needs at least one pkcs11_attestation_roots_pem vendor root",
			api.ErrEdgeDelegationInvalid)
	}
	if req.RenewalWindowDays < 0 || req.RenewalWindowDays > maxEdgeRenewalWindowDays {
		return api.EdgeSegmentPolicy{}, fmt.Errorf("%w: renewal_window_days must be between 1 and %d (0 takes the %d-day default)",
			api.ErrEdgeDelegationInvalid, maxEdgeRenewalWindowDays, defaultEdgeRenewalWindowDays)
	}
	if err := s.orch.SetEdgeSegmentPolicy(ctx, tenantID, projections.EdgeSegmentPolicySet{
		SegmentID:                 segmentID,
		Enabled:                   req.Enabled,
		AttestationRootsPEM:       req.AttestationRootsPEM,
		PermittedDNSDomains:       req.PermittedDNSDomains,
		ExcludedDNSDomains:        req.ExcludedDNSDomains,
		AllowedKeyProviders:       allowedProviders,
		RenewalEnabled:            req.RenewalEnabled,
		RenewalWindowDays:         req.RenewalWindowDays,
		PKCS11AttestationRootsPEM: req.PKCS11AttestationRootsPEM,
		RequirePKCS11Attestation:  req.RequirePKCS11Attestation,
	}); err != nil {
		return api.EdgeSegmentPolicy{}, err
	}
	policy, _, err := s.store.GetEdgeSegmentPolicy(ctx, tenantID, segmentID)
	if err != nil {
		return api.EdgeSegmentPolicy{}, err
	}
	return s.policyView(ctx, tenantID, policy), nil
}

func (s *edgeDelegationService) ListSegmentPolicies(ctx context.Context, tenantID string) ([]api.EdgeSegmentPolicy, error) {
	policies, err := s.store.ListEdgeSegmentPolicies(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]api.EdgeSegmentPolicy, 0, len(policies))
	for _, p := range policies {
		out = append(out, s.policyView(ctx, tenantID, p))
	}
	return out, nil
}

func (s *edgeDelegationService) MintDelegation(ctx context.Context, tenantID string, req api.EdgeDelegationMintRequest) (api.EdgeDelegation, error) {
	segmentID := strings.TrimSpace(req.SegmentID)
	caID := strings.TrimSpace(req.CAID)
	host := strings.TrimSpace(req.Host)
	if segmentID == "" || caID == "" || host == "" {
		return api.EdgeDelegation{}, fmt.Errorf("%w: segment_id, ca_id and host are required", api.ErrEdgeDelegationInvalid)
	}
	if len(req.CSRDER) == 0 {
		return api.EdgeDelegation{}, fmt.Errorf("%w: csr_der is required", api.ErrEdgeDelegationInvalid)
	}
	policy, found, err := s.store.GetEdgeSegmentPolicy(ctx, tenantID, segmentID)
	if err != nil {
		return api.EdgeDelegation{}, err
	}
	if !found || !policy.Enabled {
		// Default OFF, stated as the refusal reason: the exception to the
		// signing boundary exists only where an operator turned it on.
		return api.EdgeDelegation{}, fmt.Errorf(
			"%w: segment %s has not opted in to edge delegation", api.ErrEdgeDelegationRefused, segmentID)
	}
	provider, custody, err := edgeCustodyForProvider(req.KeyProvider)
	if err != nil {
		return api.EdgeDelegation{}, fmt.Errorf("%w: %v", api.ErrEdgeDelegationInvalid, err)
	}
	if !containsEdgeProvider(policy.AllowedKeyProviders, provider) {
		return api.EdgeDelegation{}, fmt.Errorf(
			"%w: key provider %s is not allowed by segment policy; software and PKCS#11 lanes must be named explicitly",
			api.ErrEdgeDelegationRefused, provider)
	}

	// The attestation gate, shared with renewal (A220). The TPM credential
	// must verify against the roots the segment pinned, over a challenge
	// binding tenant, segment and THIS CSR. In the TPM2 custody lane the
	// attested key must also BE the CSR key. For an explicitly allowed
	// PKCS#11/software lane it authenticates the host and request only; the
	// stored assurance label preserves that distinction.
	attestation, err := deviceattest.VerifyEdgeCAAttestation(req.AttestationCredentialJSON, tenantID, segmentID, req.CSRDER,
		edgeRootsPEM(policy), provider, time.Now().UTC())
	if err != nil {
		return api.EdgeDelegation{}, edgeAttestationRefusal(err)
	}
	if err := s.checkHSMCustody(ctx, tenantID, provider, crypto.SHA256Hex(attestation.CSRKeySHA256)); err != nil {
		return api.EdgeDelegation{}, err
	}
	token, custody, err := edgeTokenCustody(provider, custody, policy, req.PKCS11AttestationChainDER, req.SmartCardHSMAttestation, req.CSRDER, time.Now().UTC())
	if err != nil {
		return api.EdgeDelegation{}, err
	}
	delegation, err := s.mintAndRecord(ctx, tenantID, edgeMint{
		segmentID: segmentID, caID: caID, host: host, commonName: strings.TrimSpace(req.CommonName),
		ttl: time.Duration(req.TTLSeconds) * time.Second, csrDER: req.CSRDER, policy: policy,
		provider: provider, custody: custody, attestation: attestation, token: token,
	})
	if err != nil {
		return api.EdgeDelegation{}, err
	}
	return edgeDelegationView(delegation, time.Now().UTC()), nil
}

// checkHSMCustody is the license check for an offline site that keeps its CA
// key in an HSM, which is Enterprise. The agent on that site holds no license,
// so the check is here. keySHA256 is the CA key asked about: after a license
// lapses, a key that was delegated before is delegated again, and no new one.
func (s *edgeDelegationService) checkHSMCustody(ctx context.Context, tenantID, provider, keySHA256 string) error {
	if provider != "pkcs11" {
		return nil
	}
	if s.hsmCustody == nil {
		return fmt.Errorf("%w: keeping an offline site's CA key in an HSM needs an Enterprise license; use tpm2 or software custody",
			api.ErrEdgeDelegationRefused)
	}
	if s.hsmCustody() {
		return nil
	}
	rows, err := s.store.ListEdgeDelegations(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, d := range rows {
		if d.KeyProvider == provider && d.RevokedAt == nil && edgeRecordedCSRKey(d) == keySHA256 {
			return nil
		}
	}
	return fmt.Errorf("%w: the Enterprise license has lapsed: sites whose CA key is already in an HSM keep renewing, but no new one can be set up; renew the license, or use tpm2 or software custody",
		api.ErrEdgeDelegationRefused)
}

func (s *edgeDelegationService) ListDelegations(ctx context.Context, tenantID string) ([]api.EdgeDelegation, error) {
	rows, err := s.store.ListEdgeDelegations(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := make([]api.EdgeDelegation, 0, len(rows))
	parentChains := make(map[string]string)
	renewedBy := map[string]string{}
	for _, d := range rows {
		if d.RenewedFrom != "" {
			renewedBy[d.RenewedFrom] = d.ID
		}
	}
	for _, d := range rows {
		view, err := s.edgeDelegationViewWithChain(ctx, tenantID, d, now, parentChains)
		if err != nil {
			return nil, err
		}
		view.RenewedBy = renewedBy[d.ID]
		out = append(out, view)
	}
	return out, nil
}

func (s *edgeDelegationService) GetDelegation(ctx context.Context, tenantID, id string) (api.EdgeDelegationDetail, error) {
	d, found, err := s.store.GetEdgeDelegation(ctx, tenantID, id)
	if err != nil {
		return api.EdgeDelegationDetail{}, err
	}
	if !found {
		return api.EdgeDelegationDetail{}, api.ErrEdgeDelegationNotFound
	}
	issuances, err := s.store.ListEdgeIssuances(ctx, tenantID, id, 200)
	if err != nil {
		return api.EdgeDelegationDetail{}, err
	}
	view, err := s.edgeDelegationViewWithChain(ctx, tenantID, d, time.Now().UTC(), nil)
	if err != nil {
		return api.EdgeDelegationDetail{}, err
	}
	if view.RenewedBy, err = s.renewedBy(ctx, tenantID, id); err != nil {
		return api.EdgeDelegationDetail{}, err
	}
	detail := api.EdgeDelegationDetail{Delegation: view}
	for _, i := range issuances {
		detail.Issuances = append(detail.Issuances, api.EdgeIssuance{
			Serial: i.Serial, Subject: i.Subject, DNSNames: i.DNSNames,
			NotBefore: i.NotBefore, NotAfter: i.NotAfter,
			IssuedAt: i.IssuedAt, ReconciledAt: i.ReconciledAt,
			WithinConstraints: i.WithinConstraints, Violation: i.Violation,
		})
	}
	return detail, nil
}

func (s *edgeDelegationService) edgeDelegationViewWithChain(ctx context.Context, tenantID string, d store.EdgeDelegation, now time.Time, parentChains map[string]string) (api.EdgeDelegation, error) {
	view := edgeDelegationView(d, now)
	// Delegations minted before the full-chain event fix retained only their
	// leaf. Recover a public parent chain only when the exact tenant-bound CA
	// still verifies as its issuer. A re-keyed or missing parent must not be
	// silently substituted with a different trust path.
	if !edgeChainHasOnlyLeaf(view.CertificatePEM) {
		return view, nil
	}
	parentChain := parentChains[d.CAID]
	if parentChain == "" {
		parent, err := s.store.GetCAAuthority(ctx, tenantID, d.CAID)
		if err != nil {
			return api.EdgeDelegation{}, fmt.Errorf("%w: historical edge CA parent is unavailable: %v", api.ErrEdgeDelegationRefused, err)
		}
		parentChain = parent.CertificatePEM
		if parentChains != nil {
			parentChains[d.CAID] = parentChain
		}
	}
	var err error
	view.CertificatePEM, err = recoverLegacyEdgeChain(view.CertificatePEM, parentChain)
	if err != nil {
		return api.EdgeDelegation{}, fmt.Errorf("%w: historical edge CA parent does not verify: %v", api.ErrEdgeDelegationRefused, err)
	}
	return view, nil
}

func edgeChainHasOnlyLeaf(chain string) bool {
	first, rest := pem.Decode([]byte(chain))
	if first == nil || first.Type != "CERTIFICATE" {
		return false
	}
	second, _ := pem.Decode(rest)
	return second == nil
}

func recoverLegacyEdgeChain(leafPEM, parentPEM string) (string, error) {
	leafDER, err := firstCertDER(leafPEM)
	if err != nil {
		return "", err
	}
	parentDER, err := firstCertDER(parentPEM)
	if err != nil {
		return "", err
	}
	if _, err := crypto.InspectEdgeReportedLeaf(parentDER, leafDER); err != nil {
		return "", err
	}
	return leafPEM + parentPEM, nil
}

func (s *edgeDelegationService) RevokeDelegation(ctx context.Context, tenantID, id, reason string) (api.EdgeDelegation, error) {
	d, found, err := s.store.GetEdgeDelegation(ctx, tenantID, id)
	if err != nil {
		return api.EdgeDelegation{}, err
	}
	if !found {
		return api.EdgeDelegation{}, api.ErrEdgeDelegationNotFound
	}
	if d.Status != "revoked" {
		if err := s.orch.RevokeEdgeDelegation(ctx, tenantID, projections.EdgeDelegationRevoked{
			ID: id, CAID: d.CAID, Serial: d.Serial,
			Reason: strings.TrimSpace(reason), RevokedAt: time.Now().UTC(),
		}); err != nil {
			return api.EdgeDelegation{}, err
		}
		d, _, err = s.store.GetEdgeDelegation(ctx, tenantID, id)
		if err != nil {
			return api.EdgeDelegation{}, err
		}
	}
	return s.edgeDelegationViewWithChain(ctx, tenantID, d, time.Now().UTC(), nil)
}

func (s *edgeDelegationService) Reconcile(ctx context.Context, tenantID, id string, req api.EdgeReconcileRequest) (api.EdgeReconcileResult, error) {
	var out api.EdgeReconcileResult
	d, found, err := s.store.GetEdgeDelegation(ctx, tenantID, id)
	if err != nil {
		return out, err
	}
	if !found {
		return out, api.ErrEdgeDelegationNotFound
	}
	delegationDER, err := firstCertDER(d.CertificatePEM)
	if err != nil {
		return out, err
	}
	constraints := crypto.EdgeConstraints{
		PermittedDNSDomains: d.PermittedDNSDomains,
		ExcludedDNSDomains:  d.ExcludedDNSDomains,
		NotAfter:            d.NotAfter,
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = d.Host
	}
	for _, reportPEM := range req.CertificatesPEM {
		block, _ := pem.Decode([]byte(reportPEM))
		if block == nil || block.Type != "CERTIFICATE" {
			out.Rejected++
			continue
		}
		leaf, err := crypto.InspectEdgeReportedLeaf(delegationDER, block.Bytes)
		if err != nil {
			// Not this delegation's issuance (or not a certificate at all).
			// Recording it here would let anyone stuff another delegation's
			// ledger; the report is refused, counted, and the count is the
			// caller's signal to investigate.
			out.Rejected++
			continue
		}
		exists, err := s.store.EdgeIssuanceExists(ctx, tenantID, id, leaf.SerialHex)
		if err != nil {
			return out, err
		}
		if exists {
			out.Already++
			continue
		}
		violation := ""
		if err := crypto.CheckEdgeReportedLeaf(constraints, leaf); err != nil {
			violation = err.Error()
		} else if d.RevokedAt != nil && leaf.NotBefore.After(*d.RevokedAt) {
			violation = "issued after the delegation was revoked"
		} else if leaf.NotAfter.After(d.NotAfter) {
			violation = "leaf outlives the delegated CA"
		}
		if err := s.orch.RecordEdgeIssuanceReconciled(ctx, tenantID, projections.EdgeIssuanceReconciled{
			DelegationID: id, Host: host, Serial: leaf.SerialHex,
			Subject: leaf.Subject, DNSNames: leaf.DNSNames,
			NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
			IssuedAt:          leaf.NotBefore,
			CertificateDER:    leaf.DER,
			CertificatePEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.DER})),
			Fingerprint:       crypto.SHA256Hex(leaf.DER),
			WithinConstraints: violation == "",
			Violation:         violation,
		}); err != nil {
			return out, err
		}
		if violation == "" {
			out.Reconciled++
		} else {
			out.Violations++
		}
	}
	return out, nil
}

func (s *edgeDelegationService) policyView(ctx context.Context, tenantID string, p store.EdgeSegmentPolicy) api.EdgeSegmentPolicy {
	name, _ := s.segmentName(ctx, tenantID, p.SegmentID)
	return api.EdgeSegmentPolicy{
		SegmentID:                p.SegmentID,
		SegmentName:              name,
		Enabled:                  p.Enabled,
		AttestationRoots:         len(p.AttestationRootsPEM),
		PermittedDNSDomains:      p.PermittedDNSDomains,
		ExcludedDNSDomains:       p.ExcludedDNSDomains,
		AllowedKeyProviders:      edgeProvidersOrDefault(p.AllowedKeyProviders),
		RenewalEnabled:           p.RenewalEnabled,
		RenewalWindowDays:        int(edgeRenewalWindow(p) / (24 * time.Hour)),
		PKCS11AttestationRoots:   len(p.PKCS11AttestationRootsPEM),
		RequirePKCS11Attestation: p.RequirePKCS11Attestation,
		UpdatedAt:                p.UpdatedAt,
	}
}

func (s *edgeDelegationService) segmentName(ctx context.Context, tenantID, segmentID string) (string, error) {
	segments, err := s.store.ListDiscoverySegments(ctx, tenantID)
	if err != nil {
		return "", err
	}
	for _, seg := range segments {
		if seg.ID == segmentID {
			return seg.Name, nil
		}
	}
	return "", fmt.Errorf("%w: segment %s is not declared; edge delegation scopes to a "+
		"declared segment, not an implied one", api.ErrEdgeDelegationInvalid, segmentID)
}

func (s *edgeDelegationService) signerForAuthority(ctx context.Context, ca store.CAAuthority) (*signing.RemoteSigner, error) {
	if ca.SignerHandle == "" {
		return nil, fmt.Errorf("%w: CA %s has no signer handle", api.ErrEdgeDelegationRefused, ca.ID)
	}
	s.mu.Lock()
	if signer := s.signers[ca.ID]; signer != nil {
		s.mu.Unlock()
		return signer, nil
	}
	s.mu.Unlock()
	client := s.signer.Client()
	if client == nil {
		return nil, api.ErrEdgeDelegationRefused
	}
	signer, err := client.SignerForDualControlHandle(ctx, ca.SignerHandle, signing.PurposeCASign, s.signAuthz)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.signers[ca.ID] = signer
	s.mu.Unlock()
	return signer, nil
}

func edgeDelegationView(d store.EdgeDelegation, now time.Time) api.EdgeDelegation {
	status := d.Status
	if status == "active" && d.Expired(now) {
		// Auto-expiry is the certificate's own clock, reported as such rather
		// than waiting for a process to flip a column.
		status = "expired"
	}
	return api.EdgeDelegation{
		ID: d.ID, SegmentID: d.SegmentID, CAID: d.CAID, Host: d.Host,
		CommonName: d.CommonName, Serial: d.Serial,
		CertificatePEM:      d.CertificatePEM,
		PermittedDNSDomains: d.PermittedDNSDomains,
		ExcludedDNSDomains:  d.ExcludedDNSDomains,
		AttestedKeySHA256:   d.AttestedKeySHA256,
		CSRKeySHA256:        d.CSRKeySHA256,
		KeyProvider:         d.KeyProvider,
		KeyStorage:          d.KeyStorage,
		KeyExportable:       d.KeyExportable,
		CustodyAssurance:    d.CustodyAssurance,
		TokenAttestation:    edgeTokenAttestationView(d),
		Status:              status,
		NotBefore:           d.NotBefore, NotAfter: d.NotAfter,
		RevokedAt: d.RevokedAt, RevokeReason: d.RevokeReason,
		RenewedFrom: d.RenewedFrom,
	}
}

type edgeCustodyEvidence struct {
	storage    string
	exportable bool
	assurance  string
}

func edgeCustodyForProvider(raw string) (string, edgeCustodyEvidence, error) {
	provider := strings.ToLower(strings.TrimSpace(raw))
	if provider == "" {
		provider = "tpm2"
	}
	switch provider {
	case "tpm2":
		return provider, edgeCustodyEvidence{storage: "device_bound", assurance: "hardware_key_attested"}, nil
	case "pkcs11":
		// The shipping agent creates a CKA_SENSITIVE, CKA_EXTRACTABLE=false
		// object. The WebAuthn TPM proof authenticates the host and CSR request,
		// but cannot cryptographically attest a separate PKCS#11 token object;
		// the assurance name says exactly that instead of laundering the host
		// TPM proof into a token-key attestation.
		return provider, edgeCustodyEvidence{storage: "pkcs11", assurance: "host_attested_operator_claim"}, nil
	case "software":
		return provider, edgeCustodyEvidence{storage: "file", exportable: true, assurance: "host_attested_software_exception"}, nil
	default:
		return "", edgeCustodyEvidence{}, fmt.Errorf("unknown key_provider %q (want tpm2, pkcs11, or software)", raw)
	}
}

func normalizeEdgeAllowedKeyProviders(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{"tpm2"}, nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		provider, _, err := edgeCustodyForProvider(raw)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[provider]; duplicate {
			return nil, fmt.Errorf("allowed_key_providers contains duplicate %q", provider)
		}
		seen[provider] = struct{}{}
		out = append(out, provider)
	}
	return out, nil
}

func edgeProvidersOrDefault(in []string) []string {
	if len(in) == 0 {
		return []string{"tpm2"}
	}
	return in
}

func containsEdgeProvider(allowed []string, provider string) bool {
	for _, candidate := range edgeProvidersOrDefault(allowed) {
		if candidate == provider {
			return true
		}
	}
	return false
}

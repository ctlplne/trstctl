// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/est"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/tenantseal"
)

// protocolLeafTTL is the lifetime of a certificate the served issuance adapters
// (ACME/EST/SCEP/CMP) sign when neither the client nor the bound certificate profile
// names one, and the longest a client may name under a profile with no maximum and
// no default. The profile's default_validity and max_validity move both limits. The
// signer separately clamps expiry to the issuing CA's lifetime.
const protocolLeafTTL = profile.DefaultLifetime

// protocolIssuer is the single seam every served HTTP/gRPC issuance protocol
// (ACME, EST, SCEP, CMP, SPIFFE, SSH) mints through. It is the EXC-WIRE-02 wire-in
// guarantee: a protocol never signs anything itself and never reaches the signer
// directly — it calls here, and here every non-negotiable is enforced in one place:
//
//   - AN-4/AN-3: the leaf is signed by Server.IssueLeafWithProfile, i.e. the
//     issuing CA key in the out-of-process signer through the internal/crypto boundary. No
//     protocol holds a private key; SCEP/CMP transport keys are their own RSA pair
//     and never the CA key.
//   - AN-1: every mint is bound to a tenant_id; the issued-cert record and the
//     revocation-table bridge are written under that tenant's RLS.
//   - AN-5: issuance runs under the orchestrator idempotency cache keyed by the
//     protocol's natural request key (ACME order, EST CSR, SCEP/CMP transaction id),
//     so a retried enrollment returns the original certificate rather than minting a
//     second one.
//   - AN-2: the minted certificate is recorded as a certificate.recorded event and
//     a protocol.issued event, so issuance is event-sourced and audited; the read
//     model is a projection.
//   - PKIGOV-002: when a default certificate profile is configured and resolves for
//     the tenant, the CSR is validated against it BEFORE signing (fail closed).
//   - EXC-WIRE-03: the served policy / RA / dual-control gate governs the
//     identities:write transition path; protocol enrollment is the machine
//     credential-request path and is gated by transport auth + the bound profile,
//     and (like the API mint) records its decision as an event. It never bypasses
//     the signer.
//
// The minted certificate event also carries the CA id, so the projector rebuilds
// ca_issued_certs for served OCSP/CRL (EXC-REVOKE-01) from the same log fact the
// inventory uses.
type protocolIssuer struct {
	revocationIssuer   func(context.Context, string, string, string, string, []byte) (string, error)
	hierarchy          *caHierarchyService
	managedStatus      func(context.Context, string, string, bool) (*revocationService, error)
	tenantServiceCheck tenancy.ServiceCheck
	issue              issueFunc                  // Server.IssueLeafWithProfile — signs through the signer (AN-3/AN-4)
	issueLicensed      issueFunc                  // PQC signer path; nil until attachPQC installs it
	inspectLicensedCSR LicensedCSRInspector       // PQC CSR detector; nil until attachPQC installs it
	parseLicensedCSR   LicensedCSRParser          // verified parser for PQC subject algorithms; nil until attachPQC installs it
	orch               *orchestrator.Orchestrator // records the cert as an event (AN-2)
	idem               *orchestrator.Idempotency  // dedupe a retried enrollment (AN-5)
	store              *store.Store               // tenant-scoped reads/writes under RLS (AN-1)
	log                *events.Log                // protocol.issued / profile decision events (AN-2)
	caID               string                     // the served issuing CA's deterministic ca_id
	defaultProfile     string                     // PKIGOV-002 served profile binding; empty = none
	leafProfile        crypto.LeafProfile         // operator profile plus tenant certificate-profile constraints at mint time
	ensureCRL          func(context.Context, string) error
	publishCRL         func(context.Context, string) error
	// tenantCrypto keeps the complete signer/event/idempotency mutation behind the
	// same tenant-domain fence as secret and worker paths.
	tenantCrypto tenantseal.Access
	// nil in production; tests use it to inject a crash-equivalent error after
	// signer/event side effects but before the idempotency result is completed.
	afterIssueSideEffects func(context.Context) error
	// upstream is the external CA registry a profile's upstream_external_ca
	// routes protocol issuance to (A159); nil or returning nil means none.
	upstream func() externalCAIssuer
	// revokeUpstream revokes a leaf an upstream CA issued at that CA, through
	// the exact external revocation the bulk API queues (A162-L4). It reports
	// false for a leaf trstctl's served CA issued; nil means none.
	revokeUpstream func(ctx context.Context, tenantID, protocolName, fingerprint, reason string) (bool, error)
}

// attestDeviceCustody records the device-bound custody claim an attested
// protocol issuance proved. The generator named is the TPM attestation key,
// by its certificate's digest, since that key's certificate identifies the TPM.
// externalCAIssuer is the external CA registry's issue seam (A159).
type externalCAIssuer interface {
	IssueExternalCA(ctx context.Context, tenantID, id, idempotencyKey, requestBinding string, req api.ExternalCAIssueRequest) (api.ExternalCAIssuedCertificate, error)
}

func (p *protocolIssuer) attestDeviceCustody(ctx context.Context, tenantID, fingerprint string, evidence *ca.DeviceAttestation) error {
	if p.orch == nil {
		return errProtocolIssuanceUnavailable
	}
	return p.orch.AttestCertificateDeviceCustody(ctx, tenantID, projections.CertificateCustodyDeviceAttested{
		Fingerprint: fingerprint, Source: projections.CertificateDeviceAttestationSourceACME,
		Format:                       evidence.Format,
		KeyGeneratedBy:               "tpm-ak:sha256:" + hex.EncodeToString(evidence.AttestationCertificateSHA256),
		Credential:                   evidence.Credential,
		Binding:                      evidence.Binding,
		PublicKeySHA256:              evidence.PublicKeySHA256,
		AttestationCertificateSHA256: evidence.AttestationCertificateSHA256,
		TrustedRootsSHA256:           evidence.TrustedRootsSHA256,
		VerifiedAt:                   evidence.VerifiedAt,
	})
}

// errProtocolIssuanceUnavailable is returned when the served path has no issuing CA
// (no signer): like the API mint, protocols then fail closed rather than mint with
// an in-process key.
var errProtocolIssuanceUnavailable = errors.New("server: protocol issuance unavailable — no out-of-process signer (fail closed)")

// IssueProtocolLeaf mints a leaf for a protocol enrollment: it validates the CSR
// against the served profile (PKIGOV-002), signs it through the signer (AN-3/AN-4)
// idempotently (AN-5), records it as an event (AN-2) under the tenant (AN-1), and
// projects its serial into the revocation table. It returns the leaf DER (protocols
// re-encode it to their wire format). It is the shared body behind the ca.CA and
// Enroller adapters below.
func (p *protocolIssuer) IssueProtocolLeaf(ctx context.Context, tenantID, protocolName, idempotencyKey string, csrDER []byte, ttl time.Duration) ([]byte, error) {
	// Generic callers may have constructed the CSR themselves. A protocol name
	// alone cannot establish who supplied its key.
	return p.issueProtocolLeafWithOrigin(ctx, tenantID, protocolName, idempotencyKey, csrDER, ttl, custody.OriginUnrecorded)
}

func (p *protocolIssuer) issueProtocolLeafWithOrigin(ctx context.Context, tenantID, protocolName, idempotencyKey string, csrDER []byte, ttl time.Duration, origin custody.KeyOrigin) ([]byte, error) {
	return p.issueProtocolLeafWithOriginProfile(ctx, tenantID, protocolName, idempotencyKey, csrDER, ttl, origin, p.defaultProfile)
}

func (p *protocolIssuer) issueProtocolLeafWithOriginProfile(ctx context.Context, tenantID, protocolName, idempotencyKey string, csrDER []byte, ttl time.Duration, origin custody.KeyOrigin, selectedProfile string) ([]byte, error) {
	leaf, _, err := p.issueProtocolLeafChainWithOriginProfile(ctx, tenantID, protocolName, idempotencyKey, csrDER, ttl, origin, selectedProfile)
	return leaf, err
}

// issueProtocolLeafChainWithOriginProfile also returns the issuing chain PEM when
// an upstream CA issued the leaf (A159); nil means trstctl's served CA did.
func (p *protocolIssuer) issueProtocolLeafChainWithOriginProfile(ctx context.Context, tenantID, protocolName, idempotencyKey string, csrDER []byte, ttl time.Duration, origin custody.KeyOrigin, selectedProfile string) ([]byte, []byte, error) {
	var work tenancy.ServiceWork
	if p.store != nil {
		work = p.store.BeginTenantService
	}
	ctx, release, err := work.Begin(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	if err := p.tenantServiceCheck.Check(ctx, tenantID); err != nil {
		return nil, nil, err
	}
	if p.tenantCrypto == nil {
		return p.issueProtocolLeafChainForProfile(ctx, tenantID, protocolName, idempotencyKey, csrDER, ttl, origin, selectedProfile)
	}
	var leaf, chain []byte
	err = withTenantCipher(ctx, p.tenantCrypto, nil, tenantID, func(scoped context.Context, _ tenantseal.Cipher) (err error) {
		leaf, chain, err = p.issueProtocolLeafChainForProfile(scoped, tenantID, protocolName, idempotencyKey, csrDER, ttl, origin, selectedProfile)
		return err
	})
	return leaf, chain, err
}

func (p *protocolIssuer) issueProtocolLeaf(ctx context.Context, tenantID, protocolName, idempotencyKey string, csrDER []byte, ttl time.Duration, origin custody.KeyOrigin) ([]byte, error) {
	return p.issueProtocolLeafForProfile(ctx, tenantID, protocolName, idempotencyKey, csrDER, ttl, origin, p.defaultProfile)
}

func (p *protocolIssuer) issueProtocolLeafForProfile(ctx context.Context, tenantID, protocolName, idempotencyKey string, csrDER []byte, ttl time.Duration, origin custody.KeyOrigin, selectedProfile string) ([]byte, error) {
	leaf, _, err := p.issueProtocolLeafChainForProfile(ctx, tenantID, protocolName, idempotencyKey, csrDER, ttl, origin, selectedProfile)
	return leaf, err
}

func (p *protocolIssuer) issueProtocolLeafChainForProfile(ctx context.Context, tenantID, protocolName, idempotencyKey string, csrDER []byte, ttl time.Duration, origin custody.KeyOrigin, selectedProfile string) ([]byte, []byte, error) {
	if err := requireACMERequestRegistration(ctx, p.store, p.log, tenantID); err != nil {
		return nil, nil, err
	}
	if p.issue == nil {
		return nil, nil, errProtocolIssuanceUnavailable
	}
	if tenantID == "" {
		// AN-1: a protocol mount that did not resolve a tenant must not mint into a
		// shared/blank tenant. Fail closed.
		return nil, nil, errors.New("server: protocol issuance requires a tenant (AN-1)")
	}
	// Zero means the client named no lifetime; the bound profile decides it.
	ttl = max(ttl, 0)
	if idempotencyKey == "" {
		// Derive a deterministic key from the CSR so a retried enrollment without an
		// explicit key still dedupes (AN-5). The fingerprint is over the request bytes.
		idempotencyKey = protocolName + ":" + fingerprintOf(csrDER)
	}
	idemKey := "protocol-issue:" + idempotencyKey
	if previous := renewedLeaf(ctx, tenantID, protocolName, csrDER); previous != nil {
		ctx = context.WithValue(ctx, previousLeafKey{}, previous)
	}
	route, err := p.profileRoute(ctx, tenantID, selectedProfile)
	if err != nil {
		return nil, nil, err
	}
	if admitted, ok := ctx.Value(admittedEnrollmentRoute{}).(enrollmentRoute); ok && admitted != route {
		return nil, nil, errors.New("server: enrollment authority changed after admission")
	}
	if route.external != "" {
		return p.issueUpstream(ctx, tenantID, protocolName, idemKey, csrDER, ttl, origin, selectedProfile, route.external)
	}
	issuerID := p.caID
	if route.managed != "" {
		if p.hierarchy == nil || p.managedStatus == nil {
			return nil, nil, api.ErrCAHierarchyUnavailable
		}
		issuerID = route.managed
	}
	// Idempotent on (tenant, key): the first enrollment mints + records; a replay
	// returns the recorded leaf without minting again (AN-5).
	// The key is bound to the protocol and CSR, so a caller who names
	// someone else's key gets a conflict instead of that enrollment's
	// certificate (C0457).
	binding := crypto.SHA256Hex([]byte(protocolName + "\x00" + string(csrDER)))
	requestBinding := ""
	if route.managed != "" {
		// The historical platform binding remains byte-for-byte unchanged.
		// A managed request cannot replay another issuer's result.
		binding = crypto.SHA256Hex([]byte("protocol.managed.v1\x00" + issuerID + "\x00" + binding))
		requestBinding = binding
	}
	raw, err := p.idem.DoBound(ctx, tenantID, idemKey, binding, func(ctx context.Context) ([]byte, error) {
		recovered, err := recoverCertificatesByIssuanceKey(ctx, p.store, p.log, tenantID, idemKey)
		if err != nil {
			return nil, err
		}
		if len(recovered) > 0 {
			if len(recovered) != 1 {
				return nil, fmt.Errorf("server: protocol issuance key %q recovered %d certificates, want 1", idemKey, len(recovered))
			}
			if recovered[0].IssuanceRequestBinding != requestBinding {
				return nil, orchestrator.ErrIdempotencyConflict
			}
			if len(recovered[0].CertificateDER) == 0 {
				return nil, fmt.Errorf("server: protocol issuance key %q recovered certificate without DER", idemKey)
			}
			return append([]byte(nil), recovered[0].CertificateDER...), nil
		}
		csrInfo, parsedLicensedCSR, err := p.inspectCSR(csrDER)
		if err != nil {
			return nil, fmt.Errorf("server: protocol CSR does not parse: %w", err)
		}
		dnsNames := protocolDNSNames(csrInfo)
		// PKIGOV-002 served profile gate: validate before signing, fail closed, and
		// record the decision (AN-2). An unbound mount still applies the
		// tenant's sole active certificate profile.
		leafProfile, selectedTTL, applied, err := p.enforceRoutedProfileUse(ctx, tenantID, protocolName, selectedProfile, csrInfo, dnsNames, ttl, &route)
		if err != nil {
			return nil, err
		}
		if selectedProfile == "" {
			if err := subjectKeyBelowFloor(csrInfo.KeyAlgorithm, csrInfo.KeyBits); err != nil {
				return nil, err
			}
		}
		if len(csrInfo.DNSNames) == 0 && len(dnsNames) == 1 && dnsNames[0] == csrInfo.CommonName {
			// Legacy EST/SCEP/CMP enrollments commonly carry only a subject CN.
			// The authenticated protocol enrollment and selected profile have
			// admitted that exact name. Bind it explicitly so the signer can
			// distinguish this from a CSR with a different authorized SAN.
			leafProfile.AuthorizedSubjectNames = []string{dnsNames[0]}
		}
		if err := refuseCompromisedCSRKey(ctx, p.store, tenantID, csrDER); err != nil {
			return nil, err
		}
		// Sign through the signer (AN-3/AN-4). Post-quantum CSR formats are recognized
		// only through the attach seam; the server sees a boolean and does not import
		// the implementation.
		var certDER []byte
		if route.managed != "" {
			leaf, _, err := p.hierarchy.signLeafForExactAuthority(ctx, tenantID, issuerID, csrDER, selectedTTL, leafProfile, origin, exactAuthorityLeafOptions{})
			if err != nil {
				return nil, err
			}
			certDER = leaf.DER
		} else {
			issue := p.issue
			useLicensedSigner := parsedLicensedCSR
			if !useLicensedSigner && p.inspectLicensedCSR != nil {
				useLicensedSigner, err = p.inspectLicensedCSR(csrDER, csrInfo)
				if err != nil {
					return nil, err
				}
			}
			if useLicensedSigner {
				if p.issueLicensed == nil {
					return nil, errors.New("server: licensed protocol issuance unavailable (fail closed)")
				}
				issue = p.issueLicensed
			}
			leafPEM, err := issue(withPlatformIssuanceTenant(ctx, tenantID), csrDER, selectedTTL, leafProfile)
			if err != nil {
				return nil, err
			}
			blk, _ := pem.Decode(leafPEM)
			if blk == nil {
				return nil, errors.New("server: protocol-issued certificate is not PEM")
			}
			certDER = blk.Bytes
		}
		info, err := certinfo.Inspect(certDER)
		if err != nil {
			return nil, err
		}
		if parsedLicensedCSR {
			info.KeyAlgorithm = csrInfo.KeyAlgorithm
			info.PublicKeyBits = csrInfo.KeyBits
		}
		// Record the minted cert as an event (AN-2): the inventory read model is a
		// projection, so a protocol-issued cert is visible, auditable, and survives a
		// read-model rebuild. Bound to the tenant (AN-1).
		nb, na := info.NotBefore, info.NotAfter
		recordCtx := ctx
		if previous, ok := ctx.Value(acmeRenewsLeafKey{}).([]byte); ok {
			recordCtx = withDeviceRenewal(ctx, tenantID, protocolName, issuerID, previous, csrDER)
		}
		record := store.Certificate{
			CAID: issuerID, Subject: info.Subject, SANs: sansOf(info), Issuer: info.Issuer,
			Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
			KeyAlgorithm: info.KeyAlgorithm, NotBefore: &nb, NotAfter: &na,
			Source: "protocol:" + protocolName, CertificateDER: append([]byte(nil), certDER...),
			OwnerID:                optionalOwner(applied.DefaultOwnerID),
			IssuanceProfile:        applied.Name,
			IssuanceIdempotencyKey: idemKey, IssuanceRequestBinding: requestBinding,
			// The enrollment adapter knows whether it received a client CSR.
			// That establishes neither storage nor exportability nor an actor.
			KeyOrigin: string(origin),
			// A244-L4: the enrollment path that issued it, which stays when a
			// later observation changes the source.
			EnrollmentProtocol: protocolName,
		}
		if fromPKIEngine(ctx) {
			// The secret store's engine is a way to ask over the API, not an
			// enrollment protocol, and its certificates are listed as issued, as before.
			record.Source, record.EnrollmentProtocol = "issued", ""
		}
		if err := p.recordEnrollmentCertificate(recordCtx, tenantID, csrDER, record); err != nil {
			return nil, err
		}
		// Emit a protocol-specific issuance event so the served protocol path is
		// auditable distinctly from the API mint (AN-2). A nil log is a no-op.
		p.auditIssued(ctx, tenantID, protocolName, info.SerialNumber)
		if p.afterIssueSideEffects != nil {
			if err := p.afterIssueSideEffects(ctx); err != nil {
				return nil, err
			}
		}
		return certDER, nil
	})
	if err != nil {
		return nil, nil, err
	}
	if route.managed != "" {
		return p.managedEnrollmentResponse(ctx, tenantID, issuerID, raw)
	}
	if err := p.ensureTenantCRL(ctx, tenantID); err != nil {
		return nil, nil, err
	}
	return raw, nil, nil
}

// issueUpstream brokers protocol issuance to the external CA a profile names
// (A159): the protocol-side profile checks run here; the registry's issuance
// service checks the profile again under the same protocol, signs through the
// upstream (AD CS behind its template), records the certificate, and dedupes on
// this enrollment's idempotency key. It returns the leaf and the upstream's
// chain.
func (p *protocolIssuer) issueUpstream(ctx context.Context, tenantID, protocolName, idemKey string, csrDER []byte, ttl time.Duration, origin custody.KeyOrigin, selectedProfile, upstream string) ([]byte, []byte, error) {
	var registry externalCAIssuer
	if p.upstream != nil {
		registry = p.upstream()
	}
	if registry == nil {
		return nil, nil, fmt.Errorf("server: profile %q routes to external CA %q, which is not configured (fail closed)", selectedProfile, upstream)
	}
	csrInfo, _, err := p.inspectCSR(csrDER)
	if err != nil {
		return nil, nil, fmt.Errorf("server: protocol CSR does not parse: %w", err)
	}
	dnsNames := protocolDNSNames(csrInfo)
	_, ttl, err = p.enforceRoutedProfile(ctx, tenantID, protocolName, selectedProfile, csrInfo, dnsNames, ttl, &enrollmentRoute{external: upstream})
	if err != nil {
		return nil, nil, err
	}
	binding, err := json.Marshal(struct {
		Operation string   `json:"operation"`
		TenantID  string   `json:"tenant_id"`
		Protocol  string   `json:"protocol"`
		Upstream  string   `json:"upstream"`
		IssueKey  string   `json:"issue_key"`
		CSRDER    []byte   `json:"csr_der"`
		DNSNames  []string `json:"dns_names"`
		TTLNanos  int64    `json:"ttl_nanos"`
	}{"protocol.issue.upstream", tenantID, protocolName, upstream, idemKey, csrDER, dnsNames, int64(ttl)})
	if err != nil {
		return nil, nil, err
	}
	defer secret.Wipe(binding)
	issued, err := registry.IssueExternalCA(ctx, tenantID, upstream, idemKey, crypto.SHA256Hex(binding), api.ExternalCAIssueRequest{
		CSRDER: append([]byte(nil), csrDER...), DNSNames: append([]string(nil), dnsNames...), TTLSeconds: int64(ttl / time.Second),
		ProfileName: selectedProfile, KeyOrigin: string(origin), Protocol: protocolName,
		RenewsLeafDER: renewedLeaf(ctx, tenantID, protocolName, csrDER),
	})
	if err != nil {
		return nil, nil, err
	}
	leaf, rest := pem.Decode([]byte(issued.CertificatePEM))
	if leaf == nil || leaf.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("server: external CA %q returned no leaf certificate", upstream)
	}
	p.auditIssued(ctx, tenantID, protocolName, issued.Serial)
	return leaf.Bytes, bytes.TrimSpace(rest), nil
}

// inspectCSR is the one served parser decision for every enrollment protocol.
// Core verifies algorithms it implements first. Only when that fails may the
// attached parser claim and verify the request; unrecognized requests
// retain the original core failure.
func (p *protocolIssuer) inspectCSR(csrDER []byte) (crypto.CSRInfo, bool, error) {
	info, coreErr := crypto.InspectCSR(csrDER)
	if coreErr == nil {
		return info, false, nil
	}
	if p.parseLicensedCSR != nil {
		licensed, recognized, err := p.parseLicensedCSR(csrDER)
		if err != nil {
			return crypto.CSRInfo{}, recognized, err
		}
		if recognized {
			return licensed, true, nil
		}
	}
	return crypto.CSRInfo{}, false, coreErr
}

func (p *protocolIssuer) verifyCSR(csrDER []byte) error {
	_, _, err := p.inspectCSR(csrDER)
	return err
}

func (p *protocolIssuer) inspectCSRInfo(csrDER []byte) (crypto.CSRInfo, error) {
	info, _, err := p.inspectCSR(csrDER)
	return info, err
}

// RevokeProtocolLeaf records an authorized served-protocol revocation. Protocol
// packages call this only after their own wire-level authorization succeeds (for
// ACME, RFC 8555 §7.6 account-key or certificate-key authorization). The platform
// effect is idempotent by certificate fingerprint (AN-5), tenant-scoped (AN-1), and
// event-sourced through certificate.revoked (AN-2), whose projection also updates
// the issued-cert responder row so served OCSP and CRL answer revoked for the serial.
func (p *protocolIssuer) RevokeProtocolLeaf(ctx context.Context, tenantID, protocolName string, fingerprint, serial string, reasonCode int, certDER []byte) error {
	if p.tenantCrypto == nil {
		return p.revokeProtocolLeaf(ctx, tenantID, protocolName, fingerprint, serial, reasonCode, certDER)
	}
	return withTenantCipher(ctx, p.tenantCrypto, nil, tenantID, func(scoped context.Context, _ tenantseal.Cipher) error {
		return p.revokeProtocolLeaf(scoped, tenantID, protocolName, fingerprint, serial, reasonCode, certDER)
	})
}

func (p *protocolIssuer) revokeProtocolLeaf(ctx context.Context, tenantID, protocolName string, fingerprint, serial string, reasonCode int, certDER []byte) error {
	namedReason, validReason := crypto.RevocationReasonFromCRLCode(reasonCode)
	if !validReason {
		return fmt.Errorf("server: protocol revoke reason %d is not an assigned RFC 5280 CRL reason", reasonCode)
	}
	reason := string(namedReason)
	if err := requireACMERequestRegistration(ctx, p.store, p.log, tenantID); err != nil {
		return err
	}
	if tenantID == "" {
		return errors.New("server: protocol revocation requires a tenant (AN-1)")
	}
	if fingerprint == "" || serial == "" {
		info, err := certinfo.Inspect(certDER)
		if err != nil {
			return fmt.Errorf("server: protocol revoke certificate does not parse: %w", err)
		}
		if fingerprint == "" {
			fingerprint = info.SHA256Fingerprint
		}
		if serial == "" {
			serial = info.SerialNumber
		}
	}
	if fingerprint == "" {
		return errors.New("server: protocol revoke requires a certificate fingerprint")
	}
	if serial == "" {
		return errors.New("server: protocol revoke requires a certificate serial")
	}
	if p.revokeUpstream != nil {
		// A162-L4: a leaf a profile's upstream CA issued (A159) is revoked at
		// that CA, not refused, and trstctl's own CRL does not list it.
		handled, err := p.revokeUpstream(ctx, tenantID, protocolName, fingerprint, reason)
		if handled || err != nil {
			return err
		}
	}
	issuerID := p.caID
	if p.revocationIssuer != nil {
		selected, err := p.revocationIssuer(ctx, tenantID, protocolName, fingerprint, serial, certDER)
		if err != nil {
			return err
		}
		issuerID = selected
		if issuerID != p.caID && p.managedStatus == nil {
			return api.ErrCAHierarchyUnavailable
		}
	}
	key := "protocol-revoke:" + protocolName + ":" + fingerprint
	revoke := func(ctx context.Context) ([]byte, error) {
		now := time.Now()
		if err := p.orch.RevokeCertificateForCA(ctx, tenantID, fingerprint, serial, issuerID, reason, reasonCode, now); err != nil {
			return nil, err
		}
		p.auditRevoked(ctx, tenantID, protocolName, serial, reasonCode)
		return []byte("revoked:" + serial), nil
	}
	_, err := p.idem.Do(ctx, tenantID, key, revoke)
	if errors.Is(err, orchestrator.ErrIdempotencyConflict) {
		// An old HTTP mutation could claim this public, predictable slot with
		// a bound response. An unbound protocol claim never conflicts with its
		// own completed result; only a foreign bound claim reaches this path.
		// Continue under a distinct internal slot instead of leaving the
		// compromised certificate valid until idempotency retention expires.
		_, err = p.idem.Do(ctx, tenantID, "protocol-revoke-recovery:v1:"+protocolName+":"+fingerprint, revoke)
	}
	if err != nil {
		return err
	}
	if issuerID != p.caID {
		svc, err := p.managedStatus(ctx, tenantID, issuerID, true)
		if err != nil {
			return err
		}
		_, err = svc.generateCRLFromCurrentProjection(ctx, tenantID)
		return err
	}
	return p.publishTenantCRL(ctx, tenantID)
}

func (p *protocolIssuer) publishTenantCRL(ctx context.Context, tenantID string) error {
	if p.publishCRL == nil {
		return nil
	}
	return p.publishCRL(ctx, tenantID)
}

func (p *protocolIssuer) ensureTenantCRL(ctx context.Context, tenantID string) error {
	if p.ensureCRL == nil {
		return nil
	}
	return p.ensureCRL(ctx, tenantID)
}

// enforceProfile applies the selected certificate profile to a protocol mint
// (PKIGOV-002), mirroring the API mint's gate (internal/server/issuance.go) and the
// IssuanceService gate so all three produce the same audit shape. Generic protocols
// pass the deployment default; MDM SCEP passes its authenticated policy profile.
// A configured-but-unresolved profile fails closed.
// Protocol adapters select a lifetime internally, so shorten it to the bound
// profile's ceiling before validation. Resolve the profile once, inside the
// issuance's idempotency callback, so validation, audit and signing use one version
// and a replay still returns its original certificate after policy changes.
func (p *protocolIssuer) enforceProfile(ctx context.Context, tenantID, protocolName, selectedProfile string, csrInfo crypto.CSRInfo, dnsNames []string, ttl time.Duration) (crypto.LeafProfile, time.Duration, error) {
	return p.enforceRoutedProfile(ctx, tenantID, protocolName, selectedProfile, csrInfo, dnsNames, ttl, nil)
}

func (p *protocolIssuer) enforceRoutedProfile(ctx context.Context, tenantID, protocolName, selectedProfile string, csrInfo crypto.CSRInfo, dnsNames []string, ttl time.Duration, expected *enrollmentRoute) (crypto.LeafProfile, time.Duration, error) {
	leaf, ttl, _, err := p.enforceRoutedProfileUse(ctx, tenantID, protocolName, selectedProfile, csrInfo, dnsNames, ttl, expected)
	return leaf, ttl, err
}

// appliedProfile is what a certificate records of the profile that admitted it.
type appliedProfile struct {
	// Name is the profile's name, empty when no profile applied.
	Name string
	// DefaultOwnerID is the team the profile names as owner of what it issues, or empty.
	DefaultOwnerID string
}

// enforceRoutedProfileUse is enforceRoutedProfile that also returns the profile that applied.
func (p *protocolIssuer) enforceRoutedProfileUse(ctx context.Context, tenantID, protocolName, selectedProfile string, csrInfo crypto.CSRInfo, dnsNames []string, ttl time.Duration, expected *enrollmentRoute) (crypto.LeafProfile, time.Duration, appliedProfile, error) {
	var rec store.ProfileRecord
	var err error
	if selectedProfile == "" {
		rec, err = unboundProtocolProfile(ctx, p.store, tenantID, protocolName)
		if err != nil {
			if errors.Is(err, errProtocolProfileBinding) {
				p.auditProfileDecision(ctx, tenantID, protocolName, rec.Name, rec.Version, "deny", err.Error())
			}
			return crypto.LeafProfile{}, 0, appliedProfile{}, err
		}
		if rec.Name == "" {
			return tenantBoundPlatformRevocationProfile(p.leafProfile, tenantID), profile.CertificateProfile{}.LifetimeFor(ttl).Effective, appliedProfile{}, nil
		}
		selectedProfile = rec.Name
	} else {
		rec, err = p.store.GetActiveProfile(ctx, tenantID, selectedProfile)
	}
	if err != nil {
		if store.IsNotFound(err) {
			msg := fmt.Sprintf("served profile %q not found", selectedProfile)
			p.auditProfileDecision(ctx, tenantID, protocolName, selectedProfile, 0, "deny", msg)
			return crypto.LeafProfile{}, 0, appliedProfile{}, fmt.Errorf("server: %s (fail closed)", msg)
		}
		return crypto.LeafProfile{}, 0, appliedProfile{}, err
	}
	var prof profile.CertificateProfile
	if err := json.Unmarshal(rec.Spec, &prof); err != nil {
		return crypto.LeafProfile{}, 0, appliedProfile{}, fmt.Errorf("server: decode profile %q: %w", selectedProfile, err)
	}
	actual, err := enrollmentRouteFor(prof)
	if err != nil {
		return crypto.LeafProfile{}, 0, appliedProfile{}, err
	}
	if expected != nil && actual != *expected {
		p.auditProfileDecision(ctx, tenantID, protocolName, selectedProfile, rec.Version, "deny", "issuer changed")
		return crypto.LeafProfile{}, 0, appliedProfile{}, errors.New("server: certificate profile issuer changed before signing")
	}
	// No enrollment adapter carries an approval bound to the exact request.
	// Check the profile version used for signing on every issuer route, even
	// when the profile changed after the device or account authenticated.
	// A rule that protects a name asks here too, whichever rule this request goes under.
	if !approvedPKIRule(ctx, rec.Name, rec.Version) {
		asked := protocolAskedNames(csrInfo)
		asked.Add(dnsNames...)
		verdict, err := p.nameVerdict(ctx, tenantID, rec.Name, asked)
		if err != nil {
			return crypto.LeafProfile{}, 0, appliedProfile{}, err
		}
		if verdict.RequiresApproval(prof.RequiresApproval) {
			p.auditProfileDecision(ctx, tenantID, protocolName, selectedProfile, rec.Version, "deny", "exact approval intent required")
			if verdict.Rule == "" {
				return crypto.LeafProfile{}, 0, appliedProfile{}, profile.ErrApprovalRequired
			}
			return crypto.LeafProfile{}, 0, appliedProfile{}, &profile.NameProtectedError{Verdict: verdict, By: protocolRequester(ctx)}
		}
	}
	prof.Name, prof.Version = rec.Name, rec.Version
	lifetime := prof.LifetimeFor(ttl)
	ttl = lifetime.Effective
	preq := prof.RequestFromCSR(csrInfo, dnsNames, profile.RequestContext{
		Protocol: protocolName, TTL: ttl, DeploymentEKUs: p.leafProfile.AllowedExtKeyUsage,
		// Without an upstream external CA the platform issuing CA signs.
		PlatformCA: actual == (enrollmentRoute{}),
	})
	requestedEKUs := preq.RequestedEKUs
	if len(prof.AllowedDNSSuffixes) > 0 {
		// C0461: the profile's suffix match is not a syntax check. A DNS identity
		// under a suffix-constrained profile must be a plain hostname.
		for _, name := range preq.DNSNames {
			if !hostnameSyntaxOK(name) {
				verr := profile.RefusedNames(fmt.Errorf("server: DNS name %q is not a valid hostname", name))
				p.auditProfileDecision(ctx, tenantID, protocolName, selectedProfile, rec.Version, "deny", verr.Error())
				return crypto.LeafProfile{}, 0, appliedProfile{}, verr
			}
		}
	}
	if verr := prof.Validate(preq); verr != nil {
		p.auditProfileDecision(ctx, tenantID, protocolName, selectedProfile, rec.Version, "deny", verr.Error())
		return crypto.LeafProfile{}, 0, appliedProfile{}, verr
	}
	p.auditProfileDecision(ctx, tenantID, protocolName, selectedProfile, rec.Version, "allow", lifetime.Reason)
	return tenantBoundPlatformRevocationProfile(leafProfileForCertificateProfile(p.leafProfile, prof, requestedEKUs), tenantID), ttl, appliedProfile{Name: rec.Name, DefaultOwnerID: prof.DefaultOwnerID}, nil
}

// hostnameSyntaxOK reports whether name is a dot-separated sequence of LDH labels
// (letters, digits, hyphen; 1-63 bytes; no leading or trailing hyphen), allowing
// one leading "*" label, within 253 bytes.
func hostnameSyntaxOK(name string) bool { return crypto.HostnameSyntaxOK(name) }

// protocolDNSNames is what a protocol CSR asks for as DNS names: its DNS SANs,
// or, for a legacy CSR with none, its common name. A common name that is a
// mailbox (stock S/MIME clients put the address there) is never a DNS name.
func protocolDNSNames(info crypto.CSRInfo) []string {
	if len(info.DNSNames) > 0 {
		return info.DNSNames
	}
	if cn := strings.TrimSpace(info.CommonName); cn != "" && !strings.Contains(cn, "@") {
		return []string{cn}
	}
	return nil
}

// caCA adapts the protocol issuer to the ca.CA interface so the built-in ACME
// server (which brokers issuance to a ca.CA) mints through the served signer path.
type protocolCAAdapter struct {
	tenantID  string
	issuer    *protocolIssuer
	caCertDER []byte
}

// Name identifies the authority in events and the issued Certificate.
func (a protocolCAAdapter) Name() string { return "trstctl-served-ca" }

// Issue implements ca.CA: it mints the leaf through the served signer path and
// returns it in the ca.Certificate shape the ACME server expects (leaf followed by
// the exact public issuer PEM, plus serial and notAfter). The ACME order's DNS names
// are authorized by the ACME challenge flow before finalize; here we sign the
// order's CSR and bind the leaf back to the served trust authority.
func (a protocolCAAdapter) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	tenant := req.TenantID
	if tenant == "" {
		tenant = a.tenantID
	}
	// New orders carry a durable identity independent of the CSR. Keep the
	// legacy CSR fallback for old in-flight orders, whose mint may already be
	// recorded under that key. Changing their key could duplicate an issuance.
	var issuanceKey string
	if req.ProviderIdempotencyKey != "" {
		issuanceKey = "acme-order:" + req.ProviderIdempotencyKey
	}
	// A55/A56: an order that selected a profile (credential-pinned or
	// client-requested) signs under that profile, not the mount default.
	selectedProfile := a.issuer.defaultProfile
	if strings.TrimSpace(req.ProfileName) != "" {
		selectedProfile = strings.TrimSpace(req.ProfileName)
	}
	if len(req.RenewsLeafDER) > 0 {
		ctx = context.WithValue(ctx, acmeRenewsLeafKey{}, req.RenewsLeafDER)
	}
	if req.Requester != "" {
		ctx = context.WithValue(ctx, protocolRequesterKey{}, req.Requester)
	}
	leafDER, upstreamChain, err := a.issuer.issueProtocolLeafChainWithOriginProfile(ctx, tenant, "acme", issuanceKey, req.CSR, req.TTL, custody.OriginRequester, selectedProfile)
	if err != nil {
		return ca.Certificate{}, err
	}
	info, err := certinfo.Inspect(leafDER)
	if err != nil {
		return ca.Certificate{}, err
	}
	if req.DeviceAttestation != nil {
		// A131: the order's key was attested device-bound; the certificate's
		// custody becomes that claim, with its evidence. A retried finalize
		// reaches here with the same issuance and replays the same claim.
		if err := a.issuer.attestDeviceCustody(ctx, tenant, info.SHA256Fingerprint, req.DeviceAttestation); err != nil {
			return ca.Certificate{}, err
		}
	}
	if upstreamChain != nil {
		// A159: the profile's upstream CA issued the leaf; the order's chain is
		// that CA's, not trstctl's served issuer.
		issuerBlock, _ := pem.Decode(upstreamChain)
		if issuerBlock == nil || issuerBlock.Type != "CERTIFICATE" {
			return ca.Certificate{}, errors.New("server: the upstream CA returned no issuing certificate for the ACME chain")
		}
		if err := crypto.VerifyLeafSignedByCA(leafDER, issuerBlock.Bytes); err != nil {
			return ca.Certificate{}, fmt.Errorf("server: ACME leaf does not chain to the upstream issuer: %w", err)
		}
		chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		chainPEM = append(chainPEM, upstreamChain...)
		chainPEM = append(chainPEM, '\n')
		return ca.Certificate{CertificatePEM: chainPEM, Serial: info.SerialNumber, NotAfter: info.NotAfter, Issuer: info.Issuer}, nil
	}
	if len(a.caCertDER) == 0 {
		return ca.Certificate{}, errors.New("server: ACME certificate chain has no served issuer")
	}
	issuerInfo, err := certinfo.Inspect(a.caCertDER)
	if err != nil {
		return ca.Certificate{}, fmt.Errorf("server: inspect ACME issuing certificate: %w", err)
	}
	if !issuerInfo.IsCA {
		return ca.Certificate{}, errors.New("server: ACME issuing certificate is not a CA")
	}
	if err := crypto.VerifyLeafSignedByCA(leafDER, a.caCertDER); err != nil {
		return ca.Certificate{}, fmt.Errorf("server: ACME leaf does not chain to served issuer: %w", err)
	}
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.caCertDER})...)
	return ca.Certificate{
		CertificatePEM: chainPEM,
		Serial:         info.SerialNumber,
		NotAfter:       info.NotAfter,
		Issuer:         info.Issuer,
	}, nil
}

// enrollerAdapter adapts the protocol issuer to the EST/SCEP/CMP Enroller interface
// (they share the same Enroll signature). It mints through the served signer path,
// tenant-scoped + idempotent + event-sourced + profile-gated.
type enrollerAdapter struct {
	tenantID string
	issuer   *protocolIssuer
}

// Enroll implements the EST/SCEP/CMP Enroller interface. A verified MDM SCEP
// policy supplies profileName; the issuer must carry it through the signer gate
// instead of silently substituting the deployment default (PKIGOV-002).
// The idempotencyKey is the protocol's natural request key (CSR hash, transaction
// id), so a retried enrollment dedupes (AN-5).
func (e enrollerAdapter) Enroll(ctx context.Context, csrDER []byte, profileName, protocol, idempotencyKey string) ([]byte, error) {
	tenant := e.tenantID
	selectedProfile := strings.TrimSpace(profileName)
	if selectedProfile == "" {
		selectedProfile = e.issuer.defaultProfile
	}
	// An EST client-supplied Idempotency-Key lives in its own namespace: it can
	// never name a SCEP, CMP, ACME or factory issuance key (C0457).
	if protocol == "est" && idempotencyKey != "" {
		idempotencyKey = "est-client:" + idempotencyKey
	}
	// This adapter receives the client CSR for simple enrollment. EST server
	// key generation has a separate interface and does not take this path.
	return inRenewalSlot(ctx, e.issuer.idem, tenant, func(ctx context.Context) ([]byte, error) {
		return e.issuer.issueProtocolLeafWithOriginProfile(ctx, tenant, protocol, idempotencyKey, csrDER, 0, custody.OriginRequester, selectedProfile)
	})
}

// servedEnrollAuth is the EST §3.2.3 HTTP authenticator for the served EST endpoint:
// it requires a valid, unexpired trstctl API Bearer token bound to the EST tenant
// (the same token mechanism the REST API uses), so EST enrollment is auth-gated and
// not anonymous. The CSR is still profile-gated and signed through the signer; this
// is the transport-level credential check on top of TLS.
// perm is the authority the bearer must hold. A zero value means
// authz.CertsRequest, the EST enrollment authority this type was written for;
// the served SSH CA reuses the same audited token path with authz.CertsIssue.
type servedEnrollAuth struct {
	tenantServiceCheck tenancy.ServiceCheck
	store              *store.Store
	tenantID           string
	perm               authz.Permission
	// authority is what a token may do now: no more than its person may.
	authority func(context.Context, store.APITokenRecord) (authz.Principal, error)
}

// requiredPermission returns the authority this endpoint demands, defaulting to
// the EST enrollment authority so existing construction sites are unchanged.
func (a servedEnrollAuth) requiredPermission() authz.Permission {
	if a.perm == "" {
		return authz.CertsRequest
	}
	return a.perm
}

// Authenticate implements est.Authenticator. It allows only a Bearer
// trstctl API token (trst_…) that resolves in the store, is unexpired, and is bound to
// this endpoint's tenant (AN-1: a token for another tenant cannot enroll here).
// Every denial carries a fixed RFC 6750 challenge; no token or store error is
// reflected into the response.
func (a servedEnrollAuth) Authenticate(r *http.Request) est.AuthenticationResult {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if h == "" {
		return servedESTBearerDenial(http.StatusUnauthorized, "")
	}
	scheme, credential, ok := strings.Cut(h, " ")
	credential = strings.TrimSpace(credential)
	if !ok || !strings.EqualFold(scheme, "Bearer") || credential == "" || strings.ContainsAny(credential, " \t") {
		return servedESTBearerDenial(http.StatusBadRequest, "invalid_request")
	}
	tok, ok := servedESTBearerCredential([]byte(credential))
	if !ok {
		return servedESTBearerDenial(http.StatusUnauthorized, "invalid_token")
	}
	defer secret.Wipe(tok)
	hash, err := auth.HashAPIToken(tok)
	if err != nil {
		return servedESTBearerDenial(http.StatusUnauthorized, "invalid_token")
	}
	if a.store == nil {
		return servedESTBearerDenial(http.StatusUnauthorized, "invalid_token")
	}
	rec, err := a.store.LookupAPITokenByHash(r.Context(), hash)
	if err != nil {
		return servedESTBearerDenial(http.StatusUnauthorized, "invalid_token")
	}
	if rec.ExpiresAt != nil && !rec.ExpiresAt.After(time.Now()) {
		return servedESTBearerDenial(http.StatusUnauthorized, "invalid_token")
	}
	// AN-1: the token's tenant must match the endpoint's tenant, then AN-5/S8.1
	// authz requires enrollment authority. A valid token without certs:issue is
	// authenticated but not authorized to mint via EST.
	if a.tenantID != "" && rec.TenantID != a.tenantID {
		return servedESTBearerDenial(http.StatusUnauthorized, "invalid_token")
	}
	tenantID := a.tenantID
	if tenantID == "" {
		tenantID = rec.TenantID
	}
	var principal authz.Principal
	if _, isRun := orchestrator.BundleRunPrincipal(rec.Subject); isRun {
		principal, err = api.BundleRunTokenPrincipal(r.Context(), a.store, rec, time.Now())
	} else if a.authority != nil {
		principal, err = a.authority(r.Context(), rec)
	} else {
		err = errors.New("server: token authority is unavailable")
	}
	if err != nil {
		return servedESTBearerDenial(http.StatusUnauthorized, "invalid_token")
	}
	if !principal.Can(a.requiredPermission(), authz.Scope{TenantID: tenantID}) {
		return servedESTBearerDenial(http.StatusForbidden, "insufficient_scope")
	}
	if err := a.tenantServiceCheck.Check(r.Context(), tenantID); err != nil {
		code := http.StatusServiceUnavailable
		if errors.Is(err, tenancy.ErrServiceUnavailable) {
			code = http.StatusForbidden
		}
		return est.AuthenticationResult{StatusCode: code, DenialCause: enrollmentdiag.CauseUnknown}
	}
	return est.AuthenticationResult{Allowed: true, Principal: principal}
}

func servedESTBearerCredential(candidate []byte) ([]byte, bool) {
	// RFC 6750 clients send the opaque token directly. The pinned libest
	// reference client instead base64-encodes the callback token before placing
	// it after "Bearer". Accept that one strict wrapper so the stock client and
	// ordinary Bearer callers reach the same hash authority.
	if len(candidate) > 256 {
		secret.Wipe(candidate)
		return nil, false
	}
	if bytes.HasPrefix(candidate, []byte(auth.TokenPrefix)) {
		return candidate, true
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(candidate)))
	n, err := base64.StdEncoding.Strict().Decode(decoded, candidate)
	secret.Wipe(candidate)
	if err != nil {
		secret.Wipe(decoded)
		return nil, false
	}
	decoded = decoded[:n]
	if !bytes.HasPrefix(decoded, []byte(auth.TokenPrefix)) {
		secret.Wipe(decoded)
		return nil, false
	}
	return decoded, true
}

func servedESTBearerDenial(status int, code string) est.AuthenticationResult {
	challenge := `Bearer realm="est"`
	if code != "" {
		challenge += `, error="` + code + `"`
	}
	challenge += `, scope="certs:issue"`
	cause := enrollmentdiag.CauseESTKeyRejected
	switch code {
	case "":
		cause = enrollmentdiag.CauseESTKeyRequired
	case "insufficient_scope":
		cause = enrollmentdiag.CauseESTScopeDenied
	}
	return est.AuthenticationResult{StatusCode: status, Challenge: challenge, DenialCause: cause}
}

// auditIssued emits the served protocol issuance as an AN-2 event so a
// protocol-minted certificate is attributable to its protocol and tenant. A nil log
// is a no-op (but the cert is still recorded via RecordCertificate above).
func (p *protocolIssuer) auditIssued(ctx context.Context, tenantID, protocolName, serial string) {
	if p.log == nil {
		return
	}
	payload, err := json.Marshal(struct {
		Protocol string `json:"protocol"`
		Serial   string `json:"serial,omitempty"`
		Decision string `json:"decision"`
	}{protocolName, serial, "allow"})
	if err != nil {
		return
	}
	p.emitProtocolAudit(ctx, "protocol.issued", tenantID, payload)
}

// emitProtocolAudit appends an after-the-fact AN-2 protocol audit event and, on
// append failure, accounts for the drop through auditsink (the process-wide
// dropped-event metric + a WARN log) instead of silently swallowing it the way a
// bare `_, _ = p.log.Append(...)` did (CORRECT-004). The authoritative inventory
// mutation already committed before this is called (the certificate is recorded /
// certificate.revoked is projected); a lost protocol audit emit must still be
// visible to an operator rather than disappearing without a trace.
func (p *protocolIssuer) emitProtocolAudit(ctx context.Context, eventType, tenantID string, data []byte) {
	_ = auditsink.Emit(ctx, auditsink.AuditorFunc(func(ctx context.Context, et, tid string, d []byte) error {
		_, err := p.log.Append(ctx, events.Event{Type: et, TenantID: tid, Data: d})
		return err
	}), nil, eventType, tenantID, data)
}

// auditRevoked emits the served protocol revocation decision as an AN-2 audit
// event. The authoritative inventory mutation is certificate.revoked from
// RevokeProtocolLeaf; this protocol event preserves the wire entrypoint that caused
// it.
func (p *protocolIssuer) auditRevoked(ctx context.Context, tenantID, protocolName, serial string, reasonCode int) {
	if p.log == nil {
		return
	}
	payload, err := json.Marshal(struct {
		Protocol   string `json:"protocol"`
		Serial     string `json:"serial,omitempty"`
		ReasonCode int    `json:"reason_code"`
		Decision   string `json:"decision"`
	}{protocolName, serial, reasonCode, "allow"})
	if err != nil {
		return
	}
	p.emitProtocolAudit(ctx, "protocol.revoked", tenantID, payload)
}

// auditProfileDecision emits the served profile-gated decision for a protocol mint
// as an AN-2 event, mirroring the API mint's issuance.profile_evaluated record so
// the served paths produce the same audit shape. A nil log is a no-op, but the deny
// (the returned error in enforceProfile) still rejects the mint.
func (p *protocolIssuer) auditProfileDecision(ctx context.Context, tenantID, protocolName, selectedProfile string, version int, decision, reason string) {
	if p.log == nil {
		return
	}
	payload, err := json.Marshal(struct {
		Profile  string `json:"profile"`
		Version  int    `json:"version"`
		Decision string `json:"decision"`
		Reason   string `json:"reason,omitempty"`
		Protocol string `json:"protocol,omitempty"`
	}{selectedProfile, version, decision, reason, protocolName})
	if err != nil {
		return
	}
	p.emitProtocolAudit(ctx, "issuance.profile_evaluated", tenantID, payload)
}

// fingerprintOf returns a stable hex fingerprint of arbitrary request bytes through
// the crypto boundary (AN-3 — this package must not import crypto/*). It is used to
// derive a deterministic idempotency key when a protocol supplies none.
func fingerprintOf(b []byte) string { return crypto.SHA256Hex(b) }

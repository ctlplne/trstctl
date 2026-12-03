// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

// issuancekeyop.go is the AGID-INT-WIRE in-signer after-approval KEY OP: the edition
// implementation of the core signing.IssuanceKeyOp seam. It is the second half of the
// gated-issuance mint over the transport (the first half is the gate's verify-before-keygen,
// verifier.go). The core signer's GatedIssue handler consults the gate BEFORE any key op
// (INV-A1) and, ONLY on an approving decision, invokes this key op INSIDE the boundary to:
//
//  1. GENERATE the agent credential key inside the signer's own custody (SignerCustody,
//     injected via UseSignerCustody) -- the private key is created in and stays in the
//     signer; it never crosses the boundary.
//  2. CERTIFY that agent key as a MINIMAL leaf under the signer-held issuing CA, stamping
//     the AGID binding extension (bind.MintCredential) that carries the gate's approved
//     BindingMaterial (chain-head digest + agent-stack representation + task-envelope digest).
//  3. Return ONLY public material: the credential's public DER + the issued certificate DER
//     (the opaque encoded record). No private key is ever placed in the result.
//
// AN-4/AN-8: this file is SIGNER-LINKED (the delegation package is what cmd/trstctl-signer
// attaches) and imports NO datastore / NATS / HTTP; it uses only internal/crypto (AN-3) and
// the core signing seam. The issuing CA private key is signer-held (a crypto.DigestSigner
// backed by locked material); only digests cross into the crypto boundary. When no issuing
// CA is provisioned at attach time, the key op bootstraps one signer-INTERNAL issuing CA
// PER TENANT (a locked key generated inside the boundary under a fixed per-tenant handle,
// self-signed), so a relying service that pins its tenant's CA never honors another
// tenant's credentials. The key survives restarts through the sealed key store; the
// self-signed certificate is re-issued over the same key before it expires. Issuance is
// never fail-OPEN: without a gate approval this key op is never reached.
//
// CUSTODY BOUNDARY -- independent AGID-claim-35, limb (a). This file is the custody half
// of the claim-35 boundary: the issuance key material (the signer-held issuing CA key,
// and every agent key minted under it) is created and kept inside the isolated signer
// process by signing.SignerCustody, whose GenerateSuccessorKey routes through the signer
// KeyFactory to crypto.GenerateLockedKey -- an mlock'd, MADV_DONTDUMP, zeroize-on-Destroy
// buffer (AN-8). Nothing but public DER and the issued certificate DER crosses back out,
// so the issuance key material is never released outside the boundary. The verify half of
// the same claim is verifier.go, which runs in this same process. Limb (b) of the claim's
// custody boundary -- an HSM/KMS with a sole authorized invoker -- is not wired to this
// path; see the custody-boundary note in verifier.go.

// IssuanceKeyOpConfig configures the in-signer issuance key op at attach time. Every field
// is optional; the zero value yields a working key op that bootstraps a signer-internal
// issuing CA and generates ECDSA-P256 agent keys.
type IssuanceKeyOpConfig struct {
	// SignerID names this signer.
	SignerID string
	// IssuingCACertDER + IssuingCASigner are a provisioned signer-held issuing CA the key
	// op certifies every tenant's agent credentials under. Both must be set to use a
	// provisioned CA; when either is empty the key op bootstraps a signer-internal CA per
	// tenant inside the boundary (locked material, self-signed). The CA private key is
	// signer-held: only digests cross into the crypto boundary (AN-4).
	IssuingCACertDER []byte
	IssuingCASigner  crypto.DigestSigner
	// AgentKeyAlgorithm is the default algorithm for a generated agent credential key when
	// the request does not specify one. Defaults to ECDSA-P256.
	AgentKeyAlgorithm crypto.Algorithm
	// IssuingCAAlgorithm is the algorithm for the bootstrap signer-internal issuing CA key
	// (used only when no CA is provisioned). Defaults to ECDSA-P256.
	IssuingCAAlgorithm crypto.Algorithm
	// Clock supplies the current time (for the bootstrap CA validity). Defaults to time.Now.
	Clock func() time.Time
}

// IssuanceKeyOp is the edition after-approval issuance key op. It satisfies
// signing.IssuanceKeyOp and opts into signer custody (UseSignerCustody). Construct it with
// NewIssuanceKeyOp and attach it via signing.WithIssuanceKeyOp in cmd/trstctl-signer.
type IssuanceKeyOp struct {
	cfg IssuanceKeyOpConfig

	mu       sync.Mutex
	custody  signing.SignerCustody // injected by the signer at construction
	caDER    []byte                // the provisioned CA, when configured
	caSigner crypto.DigestSigner
	caReady  bool
	// tenantCAs caches each tenant's bootstrapped issuing CA.
	tenantCAs map[string]*tenantIssuingCA
}

// tenantIssuingCA is one tenant's bootstrapped issuing CA: its current self-signed
// certificate and the signer-held key behind it.
type tenantIssuingCA struct {
	der      []byte
	signer   crypto.DigestSigner
	notAfter time.Time
}

// Compile-time assertions that the key op satisfies the core seam and opts into custody.
var (
	_ signing.IssuanceKeyOp = (*IssuanceKeyOp)(nil)
)

// bootstrapCATTL is the validity of a bootstrap signer-internal issuing CA certificate
// (used only when no CA is provisioned). Long enough to outlive short-lived agent
// credentials many times over.
const bootstrapCATTL = 90 * 24 * time.Hour

// bootstrapCARenewBefore re-issues a tenant's bootstrap CA certificate over the same key
// this long before it expires, so a long-running signer never certifies under an expired
// CA certificate.
const bootstrapCARenewBefore = 30 * 24 * time.Hour

// NewIssuanceKeyOp builds the in-signer issuance key op with fail-closed defaults. It does
// NOT itself perform any key op; the agent keygen/certify happens per issuance inside
// MintApprovedCredential, only after the gate approved.
func NewIssuanceKeyOp(cfg IssuanceKeyOpConfig) *IssuanceKeyOp {
	if cfg.AgentKeyAlgorithm == "" {
		cfg.AgentKeyAlgorithm = crypto.ECDSAP256
	}
	if cfg.IssuingCAAlgorithm == "" {
		cfg.IssuingCAAlgorithm = crypto.ECDSAP256
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	op := &IssuanceKeyOp{cfg: cfg}
	if len(cfg.IssuingCACertDER) > 0 && cfg.IssuingCASigner != nil {
		op.caDER = cfg.IssuingCACertDER
		op.caSigner = cfg.IssuingCASigner
		op.caReady = true
	}
	return op
}

// UseSignerCustody binds the signer's own key custody into the key op so it can generate
// the agent key INSIDE the signer (the private key never leaves). Called once at
// construction by the signer (custodyAwareIssuanceKeyOp), before serving.
func (op *IssuanceKeyOp) UseSignerCustody(c signing.SignerCustody) {
	op.mu.Lock()
	op.custody = c
	op.mu.Unlock()
}

// MintApprovedCredential performs the after-approval key op for an APPROVED gated issuance
// (INV-A1's after-approval arm). It generates the agent key inside the signer, certifies it
// under the signer-held issuing CA with the AGID binding extension carrying the gate's
// approved binding material, and returns ONLY public material. It must never be called on a
// refusal (the core gatedIssue guarantees it is not).
func (op *IssuanceKeyOp) MintApprovedCredential(_ context.Context, req signing.IssuancePreconditions, decision signing.IssuanceDecision, alg crypto.Algorithm) (signing.IssuedCredential, error) {
	if !decision.Approved {
		// Defense in depth: never mint on a non-approving decision (the core seam already
		// guarantees this, but fail closed here too).
		return signing.IssuedCredential{}, fmt.Errorf("delegation: issuance key op invoked on a non-approving decision")
	}

	// Decode the gate's approved binding material (the chain-head + agent-stack + task
	// envelope digests). This is the exact binding the gate assembled after verifying the
	// chain/attestation; the key op only STAMPS it, never recomputes trust.
	bm, err := DecodeBindingMaterial(decision.BindingMaterial)
	if err != nil {
		return signing.IssuedCredential{}, fmt.Errorf("delegation: decode approved binding material: %w", err)
	}
	issuedAt := op.cfg.Clock()
	ttlSeconds := issuanceTTLSeconds(req, issuedAt)
	if ttlSeconds <= 0 {
		return signing.IssuedCredential{}, fmt.Errorf("delegation: requested credential lifetime is expired or exceeds its chain ceiling")
	}

	op.mu.Lock()
	custody := op.custody
	op.mu.Unlock()
	if custody == nil {
		// Fail closed: without signer custody we cannot generate the agent key inside the
		// boundary, and we must NEVER accept a caller-supplied private key (AN-4/AN-8).
		return signing.IssuedCredential{}, fmt.Errorf("delegation: issuance key op has no signer custody bound")
	}

	// Resolve (or bootstrap) the tenant's signer-held issuing CA.
	caDER, caSigner, err := op.issuingCA(req.TenantID)
	if err != nil {
		return signing.IssuedCredential{}, err
	}

	// Choose the agent-key algorithm: the request's, else the configured default.
	agentAlg := alg
	if agentAlg == "" {
		agentAlg = op.cfg.AgentKeyAlgorithm
	}

	// Generate the agent credential key INSIDE the signer custody (private key stays in the
	// signer; sealed at rest when a key store is configured). The handle is derived from the
	// approved binding so it is stable per (subject, chain) and never guessable-collides.
	handle := op.agentKeyHandle(req, bm)
	agentSigner, err := custody.GenerateSuccessorKey(handle, agentAlg)
	if err != nil {
		return signing.IssuedCredential{}, fmt.Errorf("delegation: generate agent key inside signer: %w", err)
	}

	// Certify the agent key as a MINIMAL leaf under the issuing CA, stamping the AGID binding
	// extension carrying the approved binding material. Only digests cross into the crypto
	// boundary; the leaf is verified against the CA before return (bind.MintCredential fails
	// closed on an unverifiable signature).
	subjectCN := issuanceSubjectCN(req)
	agentDigestSigner, err := digestSignerOf(agentSigner)
	if err != nil {
		return signing.IssuedCredential{}, err
	}
	// Key preparation may take time, especially with external signer custody.
	// Size the certificate lifetime from a fresh clock sample immediately before
	// signing while keeping the final signed-expiry check below.
	issuedAt = op.cfg.Clock()
	ttlSeconds = issuanceTTLSeconds(req, issuedAt)
	if ttlSeconds <= 0 {
		return signing.IssuedCredential{}, fmt.Errorf("delegation: requested credential lifetime is expired or exceeds its chain ceiling")
	}
	credDER, err := MintCredential(caDER, caSigner, agentDigestSigner, subjectCN, ttlSeconds, bm)
	if err != nil {
		return signing.IssuedCredential{}, fmt.Errorf("delegation: certify agent credential: %w", err)
	}
	// X.509 signing reads the clock again after key generation. Verify the actual
	// signed expiry against the absolute delegation/request ceiling so slow
	// signing cannot add lifetime beyond a hop's authority.
	body, err := decodePreconditions(req.Preconditions)
	if err != nil {
		return signing.IssuedCredential{}, fmt.Errorf("delegation: recheck issuance chain: %w", err)
	}
	if len(body.Chain) > 0 {
		requested := time.Duration(0)
		if req.NotAfter != 0 {
			requested = time.Unix(req.NotAfter, 0).Sub(issuedAt)
		}
		ceiling, err := SubHourCeiling(body.Chain, issuedAt, requested)
		if err != nil {
			return signing.IssuedCredential{}, fmt.Errorf("delegation: recheck issuance ceiling: %w", err)
		}
		_, signedNotAfter, err := crypto.CertValidity(credDER)
		if err != nil {
			return signing.IssuedCredential{}, fmt.Errorf("delegation: inspect signed credential expiry: %w", err)
		}
		if signedNotAfter.After(issuedAt.Add(ceiling)) {
			return signing.IssuedCredential{}, fmt.Errorf("delegation: signed credential expiry %s exceeds chain ceiling %s", signedNotAfter.UTC(), issuedAt.Add(ceiling).UTC())
		}
	}

	return signing.IssuedCredential{
		CredentialPublicDER: agentSigner.Public().DER,
		EncodedRecord:       credDER,
	}, nil
}

// issuingCA returns the issuing CA (cert DER + signer) for a tenant's credentials: the
// provisioned CA when one is configured, else the tenant's signer-internal CA,
// bootstrapped the first time. The bootstrap CA key is generated inside the signer
// boundary as locked material via custody under a fixed per-tenant handle, so a restart
// re-loads the SAME key from the sealed key store; the returned signer is the custody's
// digest view of it, so its private key never leaves the signer. The self-signed
// certificate is re-issued over the same key when it nears expiry.
func (op *IssuanceKeyOp) issuingCA(tenantID string) ([]byte, crypto.DigestSigner, error) {
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.caReady {
		return op.caDER, op.caSigner, nil
	}
	if tenantID == "" {
		return nil, nil, fmt.Errorf("delegation: an agent issuing CA is per tenant and the request names no tenant")
	}
	if op.custody == nil {
		return nil, nil, fmt.Errorf("delegation: cannot bootstrap issuing CA without signer custody")
	}
	now := op.cfg.Clock()
	ca := op.tenantCAs[tenantID]
	if ca != nil && now.Before(ca.notAfter.Add(-bootstrapCARenewBefore)) {
		return ca.der, ca.signer, nil
	}
	var caDigestSigner crypto.DigestSigner
	if ca != nil {
		caDigestSigner = ca.signer
	} else {
		handle := tenantCAHandle(tenantID)
		caSigner, err := op.custody.GenerateSuccessorKey(handle, op.cfg.IssuingCAAlgorithm)
		if err != nil {
			// The handle already exists (a prior boot generated it): resolve it instead of
			// failing -- a restart-durable CA.
			resolved, rerr := op.custody.ResolvePredecessor(handle)
			if rerr != nil {
				return nil, nil, fmt.Errorf("delegation: bootstrap issuing CA key: %w", err)
			}
			caSigner = resolved
		}
		caDigestSigner, err = digestSignerOf(caSigner)
		if err != nil {
			return nil, nil, err
		}
	}
	caDER, err := crypto.SelfSignedCACert(caDigestSigner, bootstrapCACommonName(tenantID), bootstrapCATTL)
	if err != nil {
		return nil, nil, fmt.Errorf("delegation: self-sign bootstrap issuing CA: %w", err)
	}
	_, notAfter, err := crypto.CertValidity(caDER)
	if err != nil {
		return nil, nil, fmt.Errorf("delegation: read bootstrap issuing CA validity: %w", err)
	}
	if op.tenantCAs == nil {
		op.tenantCAs = make(map[string]*tenantIssuingCA)
	}
	op.tenantCAs[tenantID] = &tenantIssuingCA{der: caDER, signer: caDigestSigner, notAfter: notAfter}
	return caDER, caDigestSigner, nil
}

// IssuingCACertificate publishes the certificate of the CA that certifies a tenant's agent
// credentials, the trust root that tenant's relying services pin. It bootstraps the
// tenant's CA on first use exactly as the tenant's first issuance would. Relying services
// verify a credential's signature with the pinned CA's key, which stays the same across
// signer restarts and certificate re-issues.
func (op *IssuanceKeyOp) IssuingCACertificate(tenantID string) ([]byte, error) {
	caDER, _, err := op.issuingCA(tenantID)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), caDER...), nil
}

// tenantCAHandle is the fixed signer keystore handle for a tenant's bootstrap issuing-CA
// key, so a restart re-loads the same CA rather than rotating it. Tenant IDs are UUIDs, so
// the handle is already a valid key-store file stem.
func tenantCAHandle(tenantID string) string {
	return "agid-issuing-ca-" + tenantID
}

func bootstrapCACommonName(tenantID string) string {
	return "AGID Issuing CA " + tenantID
}

// agentKeyHandle derives a stable, unguessable-collision-resistant keystore handle for the
// agent credential key from the approved binding and the request's subject. Deriving it from
// the binding keeps the same (subject, chain) mapping to the same handle so a retried
// issuance reuses the key rather than proliferating handles.
func (op *IssuanceKeyOp) agentKeyHandle(req signing.IssuancePreconditions, bm BindingMaterial) string {
	var b []byte
	b = append(b, "agid/agentid/agent-key-handle/v1"...)
	b = append(b, req.TenantID...)
	b = append(b, 0)
	b = append(b, req.TrustAnchorRef...)
	b = append(b, 0)
	b = append(b, bm.ChainHeadDigest...)
	b = append(b, 0)
	b = append(b, bm.AgentStackDigest...)
	sum := crypto.SHA256Sum(b)
	return "agid-agent:" + hex.EncodeToString(sum[:16])
}

// digestSignerOf recovers the DIGEST-signing view of the custody's message-Signer so the
// X.509 CA/leaf helpers (which sign a pre-computed TBS digest) do not double-hash. The
// custody returns a crypto.Signer that is a thin message-view over an in-signer DigestSigner
// (crypto.SignerFromDigestSigner); crypto.DigestSignerFrom recovers that underlying
// DigestSigner without re-hashing and without the private key leaving the boundary. It fails
// closed rather than returning a re-hashing adapter that would produce invalid signatures.
func digestSignerOf(s crypto.Signer) (crypto.DigestSigner, error) {
	if ds, ok := crypto.DigestSignerFrom(s); ok {
		return ds, nil
	}
	return nil, fmt.Errorf("delegation: signer-held key does not expose a digest-signing view")
}

// issuanceTTLSeconds gives the key op a conservative lifetime. A chain-bound
// certificate reserves five seconds for signing latency, then the key op checks the
// final signed expiry before the result leaves the signer.
// Zero means refusal, never the 24-hour MintCredential fallback.
func issuanceTTLSeconds(req signing.IssuancePreconditions, now time.Time) int64 {
	body, err := decodePreconditions(req.Preconditions)
	if err != nil {
		return 0
	}
	requested := time.Duration(0)
	if req.NotAfter != 0 {
		requested = time.Unix(req.NotAfter, 0).Sub(now)
		if requested <= 0 {
			return 0
		}
	}
	if len(body.Chain) == 0 {
		if req.NotAfter == 0 {
			return CredentialTTL
		}
		return int64(requested / time.Second)
	}
	ceiling, err := SubHourCeiling(body.Chain, now, requested)
	if err != nil {
		return 0
	}
	seconds := int64(ceiling/time.Second) - 5
	if seconds <= 0 {
		return 0
	}
	return seconds
}

// issuanceSubjectCN derives the leaf subject common name from the request's asserted trust
// anchor reference (the caller-asserted subject handle), falling back to a stable default so
// a certificate always has a subject. It is non-secret.
func issuanceSubjectCN(req signing.IssuancePreconditions) string {
	if req.TrustAnchorRef != "" {
		return req.TrustAnchorRef
	}
	return "agid-agent"
}

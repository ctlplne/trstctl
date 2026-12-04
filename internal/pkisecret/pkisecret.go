// SPDX-License-Identifier: BUSL-1.1

// Package pkisecret exposes PKI issuance through the secrets API (S18.3, F67): a
// developer requests a short-lived certificate like any other dynamic secret. It
// implements dynsecret.Provider, so the certificate is leased and revokes on
// expiry (S17.1); it issues from the internal CA through the crypto boundary
// (AN-3) with profile-scoped constraints (S8.1), is policy-gated (S10.1), and is
// audited via the lease engine (AN-2).
//
// Revocation is real and event-sourced (AN-2): when a RevocationSink is wired,
// Revoke records the certificate's serial on the served revocation pipeline (the
// store-backed CRL/OCSP responder + a ca.certificate.revoked event), so a revoked
// dynamic-secret certificate actually stops validating — mirroring the served
// revocation path (CORRECT-001) at the library level. Without a sink (a bare
// single-process embed) it falls back to an in-memory liveness set, but that does
// not place the serial on a CRL/OCSP and is logged as a limitation; production
// must wire the sink. (GAP-005.)
package pkisecret

import (
	"context"
	"encoding/pem"
	"fmt"
	"math"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/dynsecret"
)

// Profile constrains certificates issued through the secrets API (S8.1).
type Profile struct {
	Name               string
	MaxTTL             time.Duration
	AllowedCommonNames map[string]bool // empty = any
}

// IssuancePlan is the secret-free result of applying the exact PKI-secret
// profile rules that execution uses. It is safe to return from an effect-free
// preview: it contains only subject/public-key metadata, never CSR bytes or key
// material.
type IssuancePlan struct {
	Profile      string
	CommonName   string
	DNSNames     []string
	EffectiveTTL time.Duration
	KeyAlgorithm string
	KeyBits      int
}

// RevocationSink is the event-sourced revocation pipeline a PKIProvider records
// against, so an issued serial is tracked for OCSP/CRL and a revocation is durably
// recorded and emitted as an event (AN-2). It is the neutral seam the platform
// wires to revocation.Service (store-backed CRL/OCSP + ca.certificate.revoked
// event); a revoked serial therefore actually stops validating (CORRECT-001 at the
// library level). All operations are tenant-scoped (AN-1).
type RevocationSink interface {
	// RecordIssued notes that the CA issued a certificate with serial, so the
	// responder can answer good (issued, not revoked) vs. unknown.
	RecordIssued(ctx context.Context, tenantID, caID, serial string) error
	// Revoke records the serial as revoked (reflected in OCSP immediately and the
	// next CRL) and emits a revocation event. Idempotent on serial.
	Revoke(ctx context.Context, tenantID, caID, serial string, reasonCode int) error
}

// PublicIssuanceSink retains the exact public leaf in the issuance event. The
// served sink implements this in addition to serial-only revocation support.
// A recording error prevents returning a credential with unrecorded issuance.
type PublicIssuanceSink interface {
	RecordIssuedCertificate(ctx context.Context, tenantID, caID, serial string, certificateDER, issuerDER []byte, keyOrigin custody.KeyOrigin) error
}

// reasonCessationOfOperation is the RFC 5280 CRLReason used for a leased
// certificate revoked because its lease ended or was explicitly revoked.
const reasonCessationOfOperation = 5

// PKIProvider issues short-lived certificates as a dynamic secret.
type PKIProvider struct {
	tenantID  string
	caID      string
	caCertDER []byte
	caSigner  crypto.DigestSigner
	profile   Profile
	gate      func(cn string) (bool, string) // optional policy gate (S10.1)
	sink      RevocationSink                 // optional event-sourced revocation pipeline (AN-2)
	keyGuard  func(ctx context.Context, spkiDER []byte) error
	leaf      crypto.LeafProfile // served revocation pointers and policy OIDs (N0103)
	signTO    time.Duration      // bound on one signer call; 0 = unbounded

	mu   sync.Mutex
	live map[string]bool
}

// Option configures a PKIProvider.
type Option func(*PKIProvider)

// WithRevocationSink wires the event-sourced revocation pipeline (the served
// revocation.Service), so issuance and revocation are recorded and a revoked
// certificate actually stops validating (AN-2, CORRECT-001). tenantID/caID scope
// the records (AN-1).
func WithRevocationSink(tenantID, caID string, sink RevocationSink) Option {
	return func(p *PKIProvider) {
		p.tenantID = tenantID
		p.caID = caID
		p.sink = sink
	}
}

// WithSubjectKeyGuard refuses, before signing, a subject key the guard
// rejects: the served build passes the tenant's recorded-compromised check
// (owner decision, batch 11). The structural weak-key checks run inside the
// signer itself.
func WithSubjectKeyGuard(guard func(ctx context.Context, spkiDER []byte) error) Option {
	return func(p *PKIProvider) { p.keyGuard = guard }
}

// WithLeafProfile gives every leaf the served profile's CRL distribution
// points, AIA OCSP and issuer URLs and certificate policy OIDs, so a relying
// party can find revocation from the certificate itself (N0103). Whatever it
// carries, the provider always clamps the leaf to the issuer's lifetime,
// refuses a timeStamping leaf and caps the validity at the profile's MaxTTL.
func WithLeafProfile(prof crypto.LeafProfile) Option {
	return func(p *PKIProvider) { p.leaf = prof }
}

// WithSignTimeout bounds one signer call, so a stuck signer cannot hold a
// request open (N0103). Zero leaves the call unbounded.
func WithSignTimeout(d time.Duration) Option {
	return func(p *PKIProvider) { p.signTO = d }
}

// leafProfile is the profile every leaf is signed under.
func (p *PKIProvider) leafProfile() crypto.LeafProfile {
	prof := p.leaf
	prof.ClampTTLToIssuer = true
	prof.RefuseTimeStamping = true
	if p.profile.MaxTTL > 0 {
		prof.MaxValidity = p.profile.MaxTTL
	}
	return prof
}

// sign signs the CSR under the leaf profile within the signer timeout.
func (p *PKIProvider) sign(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
	if p.signTO <= 0 {
		return crypto.SignLeafFromCSRWithProfile(p.caCertDER, p.caSigner, csrDER, ttl, p.leafProfile())
	}
	type result struct {
		der []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		der, err := crypto.SignLeafFromCSRWithProfile(p.caCertDER, p.caSigner, csrDER, ttl, p.leafProfile())
		done <- result{der, err}
	}()
	timer := time.NewTimer(p.signTO)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.der, r.err
	case <-timer.C:
		return nil, fmt.Errorf("signer did not answer within %s", p.signTO)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// NewPKIProvider constructs a PKIProvider over an internal CA.
func NewPKIProvider(caCertDER []byte, caSigner crypto.DigestSigner, profile Profile, gate func(string) (bool, string), opts ...Option) *PKIProvider {
	p := &PKIProvider{caCertDER: caCertDER, caSigner: caSigner, profile: profile, gate: gate, live: map[string]bool{}}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Name implements dynsecret.Provider.
func (p *PKIProvider) Name() string { return "pki" }

// TenantID returns the tenant this provider is scoped to (set via
// WithRevocationSink). Issuance and revocation records are attributed to it on the
// revocation pipeline so a serial, its OCSP/CRL status, and its ca.certificate.*
// events are tenant-bound (AN-1); empty for a bare single-tenant embed.
func (p *PKIProvider) TenantID() string { return p.tenantID }

// Generate issues a short-lived certificate. The requested common name is carried
// in the lease Role (the "secret name"); the profile and policy gate it.
func (p *PKIProvider) Generate(ctx context.Context, req dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	plan, err := p.PlanGenerated(req.Role, req.TTL)
	if err != nil {
		return dynsecret.Credential{}, err
	}
	leafKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		return dynsecret.Credential{}, err
	}
	defer leafKey.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: plan.CommonName}, leafKey)
	if err != nil {
		return dynsecret.Credential{}, err
	}
	cred, err := p.signAndRecord(ctx, plan.CommonName, csr, plan.EffectiveTTL, custody.OriginControlPlane)
	if err != nil {
		return dynsecret.Credential{}, err
	}
	// Hand the requester the certificate AND its matching leaf private key — a
	// bare cert is unusable as a TLS identity. The key leaves the locked buffer
	// only as a PKCS#8 PEM block in the returned Secret; the transient unsealed
	// DER copy is zeroized immediately after encode (AN-8).
	keyDER, err := leafKey.PKCS8()
	if err != nil {
		return dynsecret.Credential{}, fmt.Errorf("pkisecret: export leaf key: %w", err)
	}
	bundle := cred.Secret
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	secret.Wipe(keyDER) // wipe the transient unsealed DER copy
	bundle = append(bundle, keyPEM...)
	secret.Wipe(keyPEM) // keyPEM bytes now live only inside bundle (the returned Secret)
	cred.Secret = bundle
	return cred, nil
}

// GenerateFromCSR signs a caller-generated PKCS#10 request and returns only the
// certificate. The provider never receives or creates the matching private key;
// this is the custody-safe PKI-as-a-secret mode used by the native and
// Vault/OpenBao signing routes (AUD-24/B1).
func (p *PKIProvider) GenerateFromCSR(ctx context.Context, csrDER []byte, ttl time.Duration) (dynsecret.Credential, error) {
	plan, err := p.PlanFromCSR(csrDER, ttl)
	if err != nil {
		return dynsecret.Credential{}, err
	}
	return p.signAndRecord(ctx, plan.CommonName, csrDER, plan.EffectiveTTL, custody.OriginRequester)
}

// PlanGenerated applies the exact legacy server-keygen profile rules without
// generating a key, signing a certificate, recording issuance, or mutating
// provider state.
func (p *PKIProvider) PlanGenerated(commonName string, ttl time.Duration) (IssuancePlan, error) {
	if ttl < 0 {
		return IssuancePlan{}, fmt.Errorf("pkisecret: TTL cannot be negative")
	}
	if err := p.validateCommonName(commonName); err != nil {
		return IssuancePlan{}, err
	}
	return IssuancePlan{
		Profile: p.profile.Name, CommonName: commonName, DNSNames: []string{}, EffectiveTTL: p.constrainTTL(ttl),
		KeyAlgorithm: "ECDSA", KeyBits: 256,
	}, nil
}

// PlanGeneratedSeconds is the overflow-safe API form of PlanGenerated. It
// compares whole seconds with the profile limit before converting to
// time.Duration, so an attacker cannot wrap a huge JSON integer into a small or
// negative duration.
func (p *PKIProvider) PlanGeneratedSeconds(commonName string, seconds int64) (IssuancePlan, error) {
	ttl, err := p.durationFromSeconds(seconds)
	if err != nil {
		return IssuancePlan{}, err
	}
	return p.PlanGenerated(commonName, ttl)
}

// PlanFromCSR validates proof-of-possession, names, SAN kinds, subject-key
// strength, and TTL without signing or recording anything. GenerateFromCSR calls
// this same function immediately before execution.
func (p *PKIProvider) PlanFromCSR(csrDER []byte, ttl time.Duration) (IssuancePlan, error) {
	if ttl < 0 {
		return IssuancePlan{}, fmt.Errorf("pkisecret: TTL cannot be negative")
	}
	info, err := crypto.InspectCSR(csrDER)
	if err != nil {
		return IssuancePlan{}, fmt.Errorf("pkisecret: invalid certificate request: %w", err)
	}
	if err := p.validateCommonName(info.CommonName); err != nil {
		return IssuancePlan{}, err
	}
	for _, dnsName := range info.DNSNames {
		if err := p.validateCommonName(dnsName); err != nil {
			return IssuancePlan{}, fmt.Errorf("pkisecret: DNS SAN: %w", err)
		}
	}
	// The legacy PKI-secret profile described only DNS common names. Accepting
	// unconstrained IP, email, or URI SANs in the new CSR path would silently make
	// that profile broader than the route it replaces, so these types stay closed
	// until Profile grows explicit allow-lists for them.
	if len(info.IPAddresses) > 0 || len(info.EmailAddresses) > 0 || len(info.SmtpUTF8Mailboxes) > 0 || len(info.URIs) > 0 {
		return IssuancePlan{}, fmt.Errorf("pkisecret: CSR requests SAN types this profile does not permit")
	}
	switch info.KeyAlgorithm {
	case "RSA":
		if info.KeyBits < 2048 {
			return IssuancePlan{}, fmt.Errorf("pkisecret: RSA subject key is %d bits, want at least 2048", info.KeyBits)
		}
	case "ECDSA":
		if info.KeyBits < 256 {
			return IssuancePlan{}, fmt.Errorf("pkisecret: ECDSA subject key is %d bits, want at least 256", info.KeyBits)
		}
	case "Ed25519":
	default:
		return IssuancePlan{}, fmt.Errorf("pkisecret: subject key algorithm %q is not supported", info.KeyAlgorithm)
	}
	return IssuancePlan{
		Profile: p.profile.Name, CommonName: info.CommonName, DNSNames: append([]string(nil), info.DNSNames...), EffectiveTTL: p.constrainTTL(ttl),
		KeyAlgorithm: info.KeyAlgorithm, KeyBits: info.KeyBits,
	}, nil
}

// PlanFromCSRSeconds is the overflow-safe API form of PlanFromCSR.
func (p *PKIProvider) PlanFromCSRSeconds(csrDER []byte, seconds int64) (IssuancePlan, error) {
	ttl, err := p.durationFromSeconds(seconds)
	if err != nil {
		return IssuancePlan{}, err
	}
	return p.PlanFromCSR(csrDER, ttl)
}

func (p *PKIProvider) durationFromSeconds(seconds int64) (time.Duration, error) {
	if seconds < 0 {
		return 0, fmt.Errorf("pkisecret: TTL cannot be negative")
	}
	if p.profile.MaxTTL > 0 {
		maxSeconds := int64(p.profile.MaxTTL / time.Second)
		if seconds == 0 || seconds > maxSeconds {
			return p.profile.MaxTTL, nil
		}
	}
	if seconds > int64(math.MaxInt64)/int64(time.Second) {
		return 0, fmt.Errorf("pkisecret: TTL is too large")
	}
	return time.Duration(seconds) * time.Second, nil
}

func (p *PKIProvider) validateCommonName(cn string) error {
	if cn == "" {
		return fmt.Errorf("pkisecret: common name required")
	}
	if len(p.profile.AllowedCommonNames) > 0 && !p.profile.AllowedCommonNames[cn] {
		return fmt.Errorf("pkisecret: common name %q not permitted by profile %q", cn, p.profile.Name)
	}
	if p.gate != nil {
		if ok, reason := p.gate(cn); !ok {
			return fmt.Errorf("pkisecret: policy denied %q: %s", cn, reason)
		}
	}
	return nil
}

func (p *PKIProvider) constrainTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 || (p.profile.MaxTTL > 0 && ttl > p.profile.MaxTTL) {
		return p.profile.MaxTTL
	}
	return ttl
}

func (p *PKIProvider) signAndRecord(ctx context.Context, cn string, csrDER []byte, ttl time.Duration, keyOrigin custody.KeyOrigin) (dynsecret.Credential, error) {
	if p.keyGuard != nil {
		inspected, err := crypto.InspectOpaqueCSR(csrDER)
		if err != nil {
			return dynsecret.Credential{}, fmt.Errorf("pkisecret: CSR does not parse: %w", err)
		}
		if err := p.keyGuard(ctx, inspected.RawSubjectPublicKeyInfo); err != nil {
			return dynsecret.Credential{}, fmt.Errorf("pkisecret: %w", err)
		}
	}
	certDER, err := p.sign(ctx, csrDER, ttl)
	if err != nil {
		return dynsecret.Credential{}, fmt.Errorf("pkisecret: sign cert: %w", err)
	}
	// The revocation pipeline (OCSP responder, CRL generation) keys on the
	// certificate's X.509 SERIAL NUMBER. Recording a digest of the DER instead
	// meant RecordIssued and any later Revoke wrote a value nothing else could
	// match, so revoking a leased PKI secret never made the certificate answer
	// "revoked" to a relying party — the lease went away and the credential
	// stayed usable until it expired.
	issuedInfo, err := certinfo.Inspect(certDER)
	if err != nil {
		return dynsecret.Credential{}, fmt.Errorf("pkisecret: inspect issued cert: %w", err)
	}
	serial := issuedInfo.SerialNumber
	if p.sink != nil {
		if recorder, ok := p.sink.(PublicIssuanceSink); ok {
			err = recorder.RecordIssuedCertificate(ctx, p.tenantID, p.caID, serial, certDER, p.caCertDER, keyOrigin)
		} else {
			err = p.sink.RecordIssued(ctx, p.tenantID, p.caID, serial)
		}
		if err != nil {
			return dynsecret.Credential{}, fmt.Errorf("pkisecret: record issued certificate: %w", err)
		}
	}
	p.mu.Lock()
	p.live[serial] = true
	p.mu.Unlock()
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return dynsecret.Credential{
		BackendRef: serial,
		Secret:     bundle,
		Metadata:   map[string]string{"cn": cn, "serial": serial},
	}, nil
}

// Revoke records an issued certificate as revoked (idempotent). When a revocation
// sink is wired, the serial is placed on the served CRL/OCSP and a revocation
// event is emitted (AN-2), so the certificate actually stops validating; the
// in-memory liveness set is updated either way for local inspection.
func (p *PKIProvider) Revoke(ctx context.Context, serial string) error {
	p.mu.Lock()
	delete(p.live, serial)
	p.mu.Unlock()
	if p.sink != nil {
		// Record on the served revocation pipeline. This is the real invalidation:
		// the serial is written to the store-backed CRL/OCSP and a
		// ca.certificate.revoked event is emitted (AN-2). Idempotent on serial.
		if err := p.sink.Revoke(ctx, p.tenantID, p.caID, serial, reasonCessationOfOperation); err != nil {
			return fmt.Errorf("pkisecret: revoke serial %s: %w", serial, err)
		}
	}
	return nil
}

// IsLive reports whether a certificate serial is still live (test/inspection).
func (p *PKIProvider) IsLive(serial string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.live[serial]
}

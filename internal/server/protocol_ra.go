// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// The protocol RA identity (C0153, C0156).
//
// SCEP and CMP need keys of their own: a SCEP client encrypts its request to an
// RSA key, and both protocols sign their replies. The issuing CA key cannot do
// either job (it stays in the signer and only signs certificates, AN-4). The RA
// identity is therefore three certificates, each issued by the issuing CA and
// each good for exactly one job:
//
//   - the SCEP encryption certificate (keyEncipherment). Its RSA key opens
//     request envelopes, so it has to be in this process; it is sealed at rest.
//   - the SCEP reply-signing certificate (digitalSignature). Its key is held by
//     the signer.
//   - the CMP response-protection certificate (digitalSignature). Its key is
//     held by the signer.
//
// No key both decrypts and signs, and a client can check every reply against
// the CA it already trusts. That is the CA that signs the devices: when the
// default profile binds a managed CA (managed_ca_id), that CA signs the RA
// certificates too, so a client that trusts only it can check the replies. A
// CA whose constraints refuse them leaves the platform issuing CA in that
// role, and the Protocols page says so. The keys do not move: only the issuer
// of their certificates changes. The three certificates and the encryption key live
// in one sealed file that replicas share. They last 90 days and are replaced 30
// days before they expire, at start and while the server runs; an operator who
// revokes one of them in the inventory gets a fresh identity with new keys at
// the next check.

const (
	protocolRAv2Magic = "TRRA2"
	// protocolRACertTTL is how long a protocol RA certificate is valid.
	protocolRACertTTL = 90 * 24 * time.Hour
	// protocolRASCEPHandle and protocolRACMPHandle name the signer keys that
	// sign SCEP replies and protect CMP responses. A key replaced after a
	// revocation gets the same name with a random suffix.
	protocolRASCEPHandle = "protocol-ra-scep-signing"
	protocolRACMPHandle  = "protocol-ra-cmp-signing"
	// protocolRAClaimStale is when a rotation claim left by a replica that
	// died is taken over.
	protocolRAClaimStale = time.Minute
	protocolRASource     = store.CertificateSourceProtocolRA
)

// protocolRARotationInterval is how often a running server checks the
// identity: whether it is due for replacement, was revoked, or was replaced by
// another replica.
var protocolRARotationInterval = time.Hour

// protocolRARecordRetry is how soon a check is repeated while the identity in
// use is not in the inventory yet.
var protocolRARecordRetry = time.Minute

// protocolRAIdentity is one generation of the RA identity.
type protocolRAIdentity struct {
	EncCertDER  []byte
	EncKeyPKCS8 []byte

	SCEPSignCertDER []byte
	SCEPHandle      string
	scepSigner      crypto.DigestSigner

	CMPSignCertDER []byte
	CMPHandle      string
	cmpSigner      crypto.DigestSigner

	// scepIssuer and cmpIssuer name the CA that signed each protocol's
	// certificates. They are not stored: ensure sets them when it adopts or
	// issues an identity.
	scepIssuer protocolRAIssuer
	cmpIssuer  protocolRAIssuer
}

// protocolRAIssuer is the CA that signs one protocol's RA certificates.
type protocolRAIssuer struct {
	CAID string
	// CertDER is the CA certificate; ChainDER lists it first and the root last.
	CertDER  []byte
	ChainDER [][]byte
	Signer   crypto.DigestSigner
	// Managed is true when the CA is the managed CA of the default profile.
	Managed bool
	// Fallback is why the platform CA signs although the profile binds a
	// managed one: one of the protocolRAFallback codes. Empty when no
	// managed CA was wanted or it signs.
	Fallback string
	// Unknown means the answer could not be read now (a database or signer
	// that is away). The identity in use then stays as it is.
	Unknown bool
}

// same reports whether other is the same CA in the same role.
func (i protocolRAIssuer) same(other protocolRAIssuer) bool {
	return i.CAID == other.CAID && i.Managed == other.Managed && i.Fallback == other.Fallback && bytes.Equal(i.CertDER, other.CertDER)
}

// Why a managed CA does not sign the RA certificates.
const (
	// protocolRAFallbackConstraints: the CA's own constraints (name, path
	// length, usage or lifetime) refuse the certificates.
	protocolRAFallbackConstraints = "constraints"
	// protocolRAFallbackSigning: the CA did not sign when asked.
	protocolRAFallbackSigning = "signing"
	// protocolRAFallbackUnavailable: the profile's CA is not active or its key is out of reach.
	protocolRAFallbackUnavailable = "unavailable"
)

// sameGeneration compares the three public certificates issued together.
// A missing file and a legacy file both require an initial issuance.
func (id *protocolRAIdentity) sameGeneration(other *protocolRAIdentity) bool {
	if id == nil || other == nil {
		return id == other
	}
	return bytes.Equal(id.EncCertDER, other.EncCertDER) &&
		bytes.Equal(id.SCEPSignCertDER, other.SCEPSignCertDER) && bytes.Equal(id.CMPSignCertDER, other.CMPSignCertDER)
}

func (id *protocolRAIdentity) certificates() [][]byte {
	return [][]byte{id.EncCertDER, id.SCEPSignCertDER, id.CMPSignCertDER}
}

// notAfter returns the earliest expiry among the three certificates.
func (id *protocolRAIdentity) notAfter() time.Time {
	var earliest time.Time
	for _, der := range id.certificates() {
		info, err := certinfo.Inspect(der)
		if err != nil {
			return time.Time{}
		}
		if earliest.IsZero() || info.NotAfter.Before(earliest) {
			earliest = info.NotAfter
		}
	}
	return earliest
}

// protocolRADeps is what the identity needs from the rest of the server.
type protocolRADeps struct {
	caCertDER []byte
	caSigner  crypto.DigestSigner
	// replySigner binds the signer key named handle. With create set it makes
	// the key when the signer has none under that name.
	replySigner func(ctx context.Context, handle string, algorithm crypto.Algorithm, create bool) (crypto.DigestSigner, error)
	// issuers names the CA that signs the SCEP certificates and the one that
	// signs the CMP certificate. Optional: the platform CA signs all three.
	issuers func(ctx context.Context) (scep, cmp protocolRAIssuer)
	// revoked reports whether any certificate of id was revoked. Optional.
	revoked func(ctx context.Context, id *protocolRAIdentity) bool
	// record writes an identity's certificates to the inventory. It must be
	// safe to repeat. Optional.
	record func(ctx context.Context, id *protocolRAIdentity) error
	now    func() time.Time
}

type protocolRAState struct {
	keyFile string
	wrapper sealKeyWrapper
	deps    protocolRADeps

	mu      sync.Mutex
	current atomic.Pointer[protocolRAIdentity]
	// recorded is the identity whose certificates the inventory is known to
	// hold. While it differs from current, every check tries to record again.
	recorded  atomic.Pointer[protocolRAIdentity]
	recordErr error // guarded by mu
	// refused holds, by CA certificate, why that managed CA does not sign.
	// A CA that refused once is not asked again until the server restarts,
	// so a refusal does not replace the identity every hour.
	refused map[string]string // guarded by mu
}

func (st *protocolRAState) platformIssuer() protocolRAIssuer {
	return protocolRAIssuer{CAID: IssuingCAID(), CertDER: st.deps.caCertDER, ChainDER: [][]byte{st.deps.caCertDER}, Signer: st.deps.caSigner}
}

// issuers returns the CAs that should sign now. Callers hold mu.
func (st *protocolRAState) issuers(ctx context.Context) (scep, cmp protocolRAIssuer) {
	if st.deps.issuers == nil {
		p := st.platformIssuer()
		return p, p
	}
	scep, cmp = st.deps.issuers(ctx)
	current := st.current.Load()
	if scep.Unknown {
		scep = st.keepOrPlatform(current, func(id *protocolRAIdentity) protocolRAIssuer { return id.scepIssuer })
	}
	if cmp.Unknown {
		cmp = st.keepOrPlatform(current, func(id *protocolRAIdentity) protocolRAIssuer { return id.cmpIssuer })
	}
	return st.applyRefusal(scep), st.applyRefusal(cmp)
}

// keepOrPlatform is the issuer the identity in use already has, or the
// platform CA when none is in use yet.
func (st *protocolRAState) keepOrPlatform(current *protocolRAIdentity, pick func(*protocolRAIdentity) protocolRAIssuer) protocolRAIssuer {
	if current != nil {
		if kept := pick(current); len(kept.CertDER) > 0 {
			return kept
		}
	}
	p := st.platformIssuer()
	p.Fallback = protocolRAFallbackUnavailable
	return p
}

func (st *protocolRAState) applyRefusal(i protocolRAIssuer) protocolRAIssuer {
	if !i.Managed {
		return i
	}
	if reason, ok := st.refused[crypto.SHA256Hex(i.CertDER)]; ok {
		p := st.platformIssuer()
		p.Fallback = reason
		return p
	}
	return i
}

// Status reports which CA signs each protocol's RA certificates.
func (st *protocolRAState) Status() (scep, cmp protocolRAIssuer) {
	if id := st.Identity(); id != nil {
		return id.scepIssuer, id.cmpIssuer
	}
	return protocolRAIssuer{}, protocolRAIssuer{}
}

// RecordPending reports whether the identity in use is not yet in the
// inventory, and why the last attempt failed.
func (st *protocolRAState) RecordPending() (bool, error) {
	if st == nil {
		return false, nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.current.Load() != st.recorded.Load(), st.recordErr
}

// recordCurrent writes the identity in use to the inventory when that has not
// happened yet. Recording is idempotent, so every replica does it. A failure
// does not take the protocols down (the tenant may not exist yet at first
// start); it is reported and retried at the next check. Callers hold mu.
func (st *protocolRAState) recordCurrent(ctx context.Context) {
	id := st.current.Load()
	if id == nil || st.recorded.Load() == id {
		return
	}
	if st.deps.record != nil {
		if err := st.deps.record(ctx, id); err != nil {
			st.recordErr = err
			return
		}
	}
	st.recordErr = nil
	st.recorded.Store(id)
}

// Identity returns the identity in use. Nil before the first ensure.
func (st *protocolRAState) Identity() *protocolRAIdentity {
	if st == nil {
		return nil
	}
	return st.current.Load()
}

func (st *protocolRAState) now() time.Time {
	if st.deps.now != nil {
		return st.deps.now()
	}
	return time.Now()
}

var errProtocolRALegacy = errors.New("protocol RA identity predates CA-issued certificates")

// ensure loads the shared identity, replaces it when it is missing, old,
// revoked or about to expire, and makes it the one in use.
func (st *protocolRAState) ensure(ctx context.Context) (*protocolRAIdentity, error) {
	if st.keyFile == "" {
		return nil, errors.New("protocol RA key file is required")
	}
	if st.wrapper == nil {
		return nil, errors.New("protocol RA key requires a KEK")
	}
	if st.deps.caSigner == nil || len(st.deps.caCertDER) == 0 || st.deps.replySigner == nil {
		return nil, errors.New("protocol RA identity requires the issuing CA and the signer")
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	for attempt := 0; attempt < 100; attempt++ {
		loaded, err := loadProtocolRAIdentity(st.keyFile, st.wrapper)
		switch {
		case err == nil:
			if st.adopt(ctx, loaded) {
				st.recordCurrent(ctx)
				return st.current.Load(), nil
			}
		case errors.Is(err, os.ErrNotExist), errors.Is(err, errProtocolRALegacy):
			loaded = nil
		default:
			return nil, err
		}
		revoked := loaded != nil && st.deps.revoked != nil && st.deps.revoked(ctx, loaded)
		id, done, err := st.replace(ctx, loaded, revoked)
		if loaded != nil {
			secret.Wipe(loaded.EncKeyPKCS8)
		}
		if err != nil {
			return nil, err
		}
		if done {
			st.swap(id)
			st.recordCurrent(ctx)
			return id, nil
		}
		// Another replica is replacing the identity. Wait for its file.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, errors.New("protocol RA identity rotation did not settle")
}

// adopt makes a loaded identity the one in use when it is fit for use. It
// reports false when the identity must be replaced.
func (st *protocolRAState) adopt(ctx context.Context, id *protocolRAIdentity) bool {
	now := st.now()
	scep, cmp := st.issuers(ctx)
	if crypto.ProtocolRACertNeedsRenewal(id.EncCertDER, scep.CertDER, crypto.ProtocolRAKeyTransport, now, protocolRARenewBefore) ||
		crypto.ProtocolRACertNeedsRenewal(id.SCEPSignCertDER, scep.CertDER, crypto.ProtocolRAReplySigning, now, protocolRARenewBefore) ||
		crypto.ProtocolRACertNeedsRenewal(id.CMPSignCertDER, cmp.CertDER, crypto.ProtocolRAReplySigning, now, protocolRARenewBefore) {
		return false
	}
	if st.deps.revoked != nil && st.deps.revoked(ctx, id) {
		return false
	}
	id.scepIssuer, id.cmpIssuer = scep, cmp
	if current := st.current.Load(); current.sameGeneration(id) {
		secret.Wipe(id.EncKeyPKCS8)
		if current.scepIssuer.same(scep) && current.cmpIssuer.same(cmp) {
			return true
		}
		refreshed := *current
		refreshed.scepIssuer, refreshed.cmpIssuer = scep, cmp
		st.swapKeepingRecord(current, &refreshed)
		return true
	}
	var err error
	if id.scepSigner, err = st.boundSigner(ctx, id.SCEPHandle, id.SCEPSignCertDER); err != nil {
		return false
	}
	if id.cmpSigner, err = st.boundSigner(ctx, id.CMPHandle, id.CMPSignCertDER); err != nil {
		return false
	}
	st.swap(id)
	return true
}

// swapKeepingRecord replaces current by an identity with the same
// certificates, so the inventory record made for current still holds.
func (st *protocolRAState) swapKeepingRecord(current, next *protocolRAIdentity) {
	st.current.Store(next)
	st.recorded.CompareAndSwap(current, next)
}

func (st *protocolRAState) swap(id *protocolRAIdentity) {
	// The identity that was in use may still be opening a request, so its key
	// is left to the garbage collector rather than wiped under a reader.
	st.current.Store(id)
}

// boundSigner binds an existing signer key and checks it is the key certDER
// names.
func (st *protocolRAState) boundSigner(ctx context.Context, handle string, certDER []byte) (crypto.DigestSigner, error) {
	if handle == "" {
		return nil, errors.New("protocol RA identity names no signer key")
	}
	signer, err := st.deps.replySigner(ctx, handle, "", false)
	if err != nil {
		return nil, err
	}
	want, err := crypto.PublicKeyDERFromCert(certDER)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(want, signer.Public().DER) {
		return nil, errors.New("the signer key does not match the protocol RA certificate")
	}
	return signer, nil
}

// replace issues a new identity and writes it over the shared file. Only one
// replica replaces at a time: it first creates a claim file that only one can
// create. done is false when a peer is replacing or has replaced it.
func (st *protocolRAState) replace(ctx context.Context, previous *protocolRAIdentity, revoked bool) (id *protocolRAIdentity, done bool, err error) {
	claim := st.keyFile + ".rotating"
	if err := os.MkdirAll(filepath.Dir(st.keyFile), 0o700); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(claim, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- sibling of the operator-configured RA key file (CWE-22)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, false, err
		}
		if info, statErr := os.Lstat(claim); statErr == nil && time.Since(info.ModTime()) > protocolRAClaimStale {
			_ = os.Remove(claim)
		}
		return nil, false, nil
	}
	_ = f.Close()
	defer func() { _ = os.Remove(claim) }()

	// A peer may have finished between our first read and this claim.
	// Never apply a stale renewal or revocation decision to its generation.
	// Let ensure reload and validate the winner, including its signer handles.
	current, err := loadProtocolRAIdentity(st.keyFile, st.wrapper)
	switch {
	case err == nil:
		secret.Wipe(current.EncKeyPKCS8)
	case errors.Is(err, os.ErrNotExist), errors.Is(err, errProtocolRALegacy):
		current = nil
	default:
		return nil, false, err
	}
	if !current.sameGeneration(previous) {
		return nil, false, nil
	}

	id, err = st.issue(ctx, previous, revoked)
	if err != nil {
		return nil, false, err
	}
	if err := writeProtocolRAIdentity(st.keyFile, st.wrapper, id); err != nil {
		secret.Wipe(id.EncKeyPKCS8)
		return nil, false, err
	}
	return id, true, nil
}

// issue makes one generation: a new encryption key, and reply-signing keys in
// the signer. The signer keys are kept across an ordinary renewal (they never
// leave the signer) and replaced after a revocation.
func (st *protocolRAState) issue(ctx context.Context, previous *protocolRAIdentity, revoked bool) (*protocolRAIdentity, error) {
	scepHandle, cmpHandle := protocolRASCEPHandle, protocolRACMPHandle
	switch {
	case revoked:
		suffix, err := crypto.RandomBytes(6)
		if err != nil {
			return nil, err
		}
		scepHandle += "-" + hex.EncodeToString(suffix)
		cmpHandle += "-" + hex.EncodeToString(suffix)
	case previous != nil && previous.SCEPHandle != "" && previous.CMPHandle != "":
		scepHandle, cmpHandle = previous.SCEPHandle, previous.CMPHandle
	}
	id := &protocolRAIdentity{SCEPHandle: scepHandle, CMPHandle: cmpHandle}
	var err error
	// SCEP clients widely expect RSA; CMP response protection uses ECDSA.
	if id.scepSigner, err = st.deps.replySigner(ctx, scepHandle, crypto.RSA2048, true); err != nil {
		return nil, fmt.Errorf("provision the SCEP reply-signing key in the signer: %w", err)
	}
	if id.cmpSigner, err = st.deps.replySigner(ctx, cmpHandle, crypto.ECDSAP256, true); err != nil {
		return nil, fmt.Errorf("provision the CMP response-signing key in the signer: %w", err)
	}
	encKey, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		return nil, err
	}
	defer encKey.Destroy()
	scepIssuer, cmpIssuer := st.issuers(ctx)
	var scepCerts, cmpCerts [][]byte
	scepCerts, id.scepIssuer, err = st.certifyWithFallback(scepIssuer, []protocolRAJob{
		{id.scepSigner, "trstctl SCEP RA signing", crypto.ProtocolRAReplySigning},
		{encKey, "trstctl SCEP RA encryption", crypto.ProtocolRAKeyTransport},
	})
	if err != nil {
		return nil, err
	}
	cmpCerts, id.cmpIssuer, err = st.certifyWithFallback(cmpIssuer, []protocolRAJob{
		{id.cmpSigner, "trstctl CMP response signing", crypto.ProtocolRAReplySigning},
	})
	if err != nil {
		return nil, err
	}
	id.SCEPSignCertDER, id.EncCertDER, id.CMPSignCertDER = scepCerts[0], scepCerts[1], cmpCerts[0]
	if id.EncKeyPKCS8, err = encKey.PKCS8(); err != nil {
		return nil, err
	}
	return id, nil
}

// protocolRAJob is one certificate to issue: the key it certifies, its name
// and its single use.
type protocolRAJob struct {
	key        crypto.DigestSigner
	commonName string
	use        crypto.ProtocolRAUse
}

// certifyWithFallback issues the jobs' certificates from issuer. When a
// managed CA cannot do it, the platform CA does, the refusal is remembered,
// and the platform issuer is returned with the reason. An error from the
// platform CA is returned as it is: nothing can be issued then.
func (st *protocolRAState) certifyWithFallback(issuer protocolRAIssuer, jobs []protocolRAJob) ([][]byte, protocolRAIssuer, error) {
	ders, reason, err := st.certifyAll(issuer, jobs)
	if err == nil || !issuer.Managed {
		return ders, issuer, err
	}
	platform := st.platformIssuer()
	ders, _, platformErr := st.certifyAll(platform, jobs)
	if platformErr != nil {
		return nil, issuer, err
	}
	if st.refused == nil {
		st.refused = map[string]string{}
	}
	st.refused[crypto.SHA256Hex(issuer.CertDER)] = reason
	platform.Fallback = reason
	return ders, platform, nil
}

// certifyAll signs every job under issuer. For a managed CA each certificate
// is also checked against the CA's whole chain, as it will be valid once the
// next renewal is due, so a CA that expires sooner is not used.
func (st *protocolRAState) certifyAll(issuer protocolRAIssuer, jobs []protocolRAJob) (ders [][]byte, reason string, err error) {
	for _, job := range jobs {
		der, signErr := st.certify(issuer, job)
		if signErr != nil {
			return nil, protocolRAFallbackSigning, signErr
		}
		if issuer.Managed {
			if chainErr := crypto.VerifyProtocolRAChain(der, issuer.ChainDER, st.now().Add(protocolRARenewBefore)); chainErr != nil {
				return nil, protocolRAFallbackConstraints, fmt.Errorf("the %s certificate: %w", job.commonName, chainErr)
			}
		}
		ders = append(ders, der)
	}
	return ders, "", nil
}

func (st *protocolRAState) certify(issuer protocolRAIssuer, job protocolRAJob) ([]byte, error) {
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: job.commonName}, job.key)
	if err != nil {
		return nil, fmt.Errorf("create the %s request: %w", job.commonName, err)
	}
	der, err := crypto.SignProtocolRACertFromCSR(issuer.CertDER, issuer.Signer, csr, job.use, protocolRACertTTL)
	if err != nil {
		return nil, fmt.Errorf("issue the %s certificate: %w", job.commonName, err)
	}
	return der, nil
}

// --- the sealed file ---------------------------------------------------------

func loadProtocolRAIdentity(path string, wrapper sealKeyWrapper) (*protocolRAIdentity, error) {
	sealed, err := os.ReadFile(path) // #nosec G304 -- operator-configured local file path from deployment config (CWE-22)
	if err != nil {
		return nil, err
	}
	plaintext, err := seal.Open(wrapper, sealed, []byte(protocolRAAAD))
	if err != nil {
		return nil, fmt.Errorf("open sealed protocol RA identity: %w", err)
	}
	defer secret.Wipe(plaintext)
	if len(plaintext) >= len(protocolRAMagic) && string(plaintext[:len(protocolRAMagic)]) == protocolRAMagic {
		// One self-signed certificate and one key for everything.
		return nil, errProtocolRALegacy
	}
	if len(plaintext) < len(protocolRAv2Magic) || string(plaintext[:len(protocolRAv2Magic)]) != protocolRAv2Magic {
		return nil, errors.New("protocol RA identity is malformed")
	}
	rest := plaintext[len(protocolRAv2Magic):]
	fields := make([][]byte, 6)
	for i := range fields {
		if len(rest) < 4 {
			return nil, errors.New("protocol RA identity is truncated")
		}
		n := int(binary.BigEndian.Uint32(rest))
		rest = rest[4:]
		if n <= 0 || n > len(rest) {
			return nil, errors.New("protocol RA identity has an invalid field length")
		}
		fields[i] = append([]byte(nil), rest[:n]...)
		rest = rest[n:]
	}
	if len(rest) != 0 {
		secret.Wipe(fields[1])
		return nil, errors.New("protocol RA identity has trailing bytes")
	}
	return &protocolRAIdentity{
		EncCertDER: fields[0], EncKeyPKCS8: fields[1],
		SCEPSignCertDER: fields[2], SCEPHandle: string(fields[3]),
		CMPSignCertDER: fields[4], CMPHandle: string(fields[5]),
	}, nil
}

func writeProtocolRAIdentity(path string, wrapper sealKeyWrapper, id *protocolRAIdentity) error {
	plaintext := []byte(protocolRAv2Magic)
	defer func() { secret.Wipe(plaintext) }()
	for _, field := range [][]byte{
		id.EncCertDER, id.EncKeyPKCS8, id.SCEPSignCertDER, []byte(id.SCEPHandle), id.CMPSignCertDER, []byte(id.CMPHandle),
	} {
		plaintext = binary.BigEndian.AppendUint32(plaintext, uint32(len(field))) // #nosec G115 -- certificate, key and handle lengths are far below the uint32 bound (CWE-190)
		plaintext = append(plaintext, field...)
	}
	sealed, err := seal.Seal(wrapper, plaintext, []byte(protocolRAAAD))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".protocol-ra-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// --- server wiring -----------------------------------------------------------

// protocolRA builds (once) and ensures the served RA identity. scepTenant and
// cmpTenant own the inventory records of the certificates each protocol uses.
func (s *Server) protocolRA(ctx context.Context, keyFile string, wrapper sealKeyWrapper, scepTenant, cmpTenant string) (*protocolRAState, error) {
	if s.protoRA == nil {
		s.protoRA = &protocolRAState{keyFile: keyFile, wrapper: wrapper, deps: protocolRADeps{
			caCertDER:   s.caCertDER,
			caSigner:    s.caSigner,
			replySigner: s.protocolRAReplySigner,
			issuers: func(ctx context.Context) (protocolRAIssuer, protocolRAIssuer) {
				return s.protocolRAIssuers(ctx, scepTenant, cmpTenant)
			},
			revoked: func(ctx context.Context, id *protocolRAIdentity) bool {
				return s.protocolRARevoked(ctx, id, scepTenant, cmpTenant)
			},
			record: func(ctx context.Context, id *protocolRAIdentity) error {
				return s.recordProtocolRA(ctx, id, scepTenant, cmpTenant)
			},
		}}
	}
	if _, err := s.protoRA.ensure(ctx); err != nil {
		return nil, err
	}
	s.observeProtocolRA()
	return s.protoRA, nil
}

// protocolRAIssuers names the CA that signs each protocol's RA certificates:
// the managed CA the protocol's default profile binds, else the platform CA.
// A protocol that is off follows the other, so the identity is one whole.
func (s *Server) protocolRAIssuers(ctx context.Context, scepTenant, cmpTenant string) (scep, cmp protocolRAIssuer) {
	scepTenant, cmpTenant = firstNonEmpty(scepTenant, cmpTenant), firstNonEmpty(cmpTenant, scepTenant)
	scep = s.protocolRAIssuerFor(ctx, scepTenant)
	if cmpTenant == scepTenant {
		return scep, scep
	}
	return scep, s.protocolRAIssuerFor(ctx, cmpTenant)
}

func (s *Server) protocolRAIssuerFor(ctx context.Context, tenantID string) protocolRAIssuer {
	platform := protocolRAIssuer{CAID: IssuingCAID(), CertDER: s.caCertDER, ChainDER: [][]byte{s.caCertDER}, Signer: s.caSigner}
	if tenantID == "" || s.caHierarchy == nil {
		return platform
	}
	unknown := protocolRAIssuer{Unknown: true}
	issuer := s.newProtocolIssuer()
	route, err := issuer.profileRoute(ctx, tenantID, issuer.defaultProfile)
	if err != nil {
		return unknown
	}
	if route.managed == "" || route.external != "" {
		return platform
	}
	authority, err := issuer.enrollmentAuthority(ctx, tenantID, route.managed)
	if errors.Is(err, errEnrollmentAuthorityUnavailable) || store.IsNotFound(err) {
		// The CA was revoked, retired or ended. A certificate that it signed vouches for nothing
		// any more, so the platform CA takes over, and the Protocols page says why.
		platform.Fallback = protocolRAFallbackUnavailable
		return platform
	}
	if err != nil {
		return unknown
	}
	caDER, err := firstCertDER(authority.CertificatePEM)
	if err != nil {
		return unknown
	}
	chain, err := issuer.managedEnrollmentChain(ctx, tenantID)
	if err != nil || len(chain) == 0 {
		return unknown
	}
	signer, err := s.caHierarchy.signerForAuthority(ctx, authority)
	if err != nil {
		return unknown
	}
	return protocolRAIssuer{CAID: authority.ID, CertDER: caDER, ChainDER: chain, Signer: signer, Managed: true}
}

func (s *Server) protocolRAReplySigner(ctx context.Context, handle string, algorithm crypto.Algorithm, create bool) (crypto.DigestSigner, error) {
	if s.signer == nil {
		return nil, errors.New("signer is required")
	}
	c := s.signer.Client()
	if c == nil {
		return nil, errSignerAway
	}
	bound, err := c.SignerForHandleWithPurpose(ctx, handle, signing.PurposeGeneric)
	if err == nil {
		return bound, nil
	}
	if !create {
		return nil, err
	}
	generated, genErr := c.GenerateConstrainedKeyHandle(ctx, algorithm, handle,
		[]signing.KeyPurpose{signing.PurposeGeneric}, signing.PurposeGeneric)
	if genErr != nil {
		if status.Code(genErr) != codes.AlreadyExists {
			return nil, genErr
		}
		if generated, genErr = c.SignerForHandleWithPurpose(ctx, handle, signing.PurposeGeneric); genErr != nil {
			return nil, genErr
		}
	}
	return generated, nil
}

// protocolRACert is one RA certificate and the CA that issued it.
type protocolRACert struct {
	der  []byte
	caID string
}

// protocolRATenants pairs each certificate with the tenant whose inventory
// holds it: the SCEP certificates with SCEP's tenant, the CMP certificate with
// CMP's.
func protocolRATenants(id *protocolRAIdentity, scepTenant, cmpTenant string) map[string][]protocolRACert {
	out := map[string][]protocolRACert{}
	if scepTenant != "" {
		out[scepTenant] = append(out[scepTenant],
			protocolRACert{id.EncCertDER, id.scepIssuer.CAID}, protocolRACert{id.SCEPSignCertDER, id.scepIssuer.CAID})
	}
	if cmpTenant != "" {
		out[cmpTenant] = append(out[cmpTenant], protocolRACert{id.CMPSignCertDER, id.cmpIssuer.CAID})
	}
	return out
}

func (s *Server) protocolRARevoked(ctx context.Context, id *protocolRAIdentity, scepTenant, cmpTenant string) bool {
	if s.store == nil {
		return false
	}
	for tenantID, certs := range protocolRATenants(id, scepTenant, cmpTenant) {
		var fingerprints []string
		for _, cert := range certs {
			info, err := certinfo.Inspect(cert.der)
			if err != nil {
				continue
			}
			fingerprints = append(fingerprints, info.SHA256Fingerprint)
		}
		recorded, err := s.store.CertificatesByFingerprints(ctx, tenantID, fingerprints)
		if err != nil {
			// A read that failed is not a revocation; the next check asks again.
			continue
		}
		for _, cert := range recorded {
			if cert.RevokedAt != nil || cert.Status == "revoked" {
				return true
			}
		}
	}
	return false
}

// recordProtocolRA writes the certificates to the inventory (AN-2), so they
// are listed with every other certificate the CA issued and an operator can
// revoke them there.
func (s *Server) recordProtocolRA(ctx context.Context, id *protocolRAIdentity, scepTenant, cmpTenant string) error {
	if s.orch == nil {
		return nil
	}
	for tenantID, certs := range protocolRATenants(id, scepTenant, cmpTenant) {
		for _, cert := range certs {
			der := cert.der
			info, err := certinfo.Inspect(der)
			if err != nil {
				return err
			}
			origin := custody.OriginSigner
			if bytes.Equal(der, id.EncCertDER) {
				origin = custody.OriginControlPlane
			}
			nb, na := info.NotBefore, info.NotAfter
			if _, err := s.orch.RecordCertificate(ctx, tenantID, store.Certificate{
				CAID: firstNonEmpty(cert.caID, IssuingCAID()), Subject: info.Subject, SANs: sansOf(info), Issuer: info.Issuer,
				Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
				KeyAlgorithm: info.KeyAlgorithm, NotBefore: &nb, NotAfter: &na,
				Source: protocolRASource, CertificateDER: append([]byte(nil), der...),
				IssuanceIdempotencyKey: protocolRASource + ":" + info.SHA256Fingerprint,
				KeyOrigin:              string(origin),
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) observeProtocolRA() {
	if s.mProtocolRAExpiry == nil || s.protoRA == nil {
		return
	}
	if id := s.protoRA.Identity(); id != nil {
		if notAfter := id.notAfter(); !notAfter.IsZero() {
			s.mProtocolRAExpiry.Set(float64(notAfter.Unix()))
		}
	}
}

// RunProtocolRARotation keeps the SCEP/CMP RA identity fresh while the server
// runs: it replaces certificates that are due or revoked and picks up an
// identity another replica issued.
func (s *Server) RunProtocolRARotation(ctx context.Context) {
	if s.protoRA == nil {
		return
	}
	warned := false
	for {
		// An identity that is not in the inventory yet is retried soon.
		wait := protocolRARotationInterval
		pending, recordErr := s.protoRA.RecordPending()
		if pending {
			wait = protocolRARecordRetry
			if !warned && recordErr != nil && s.logger != nil {
				s.logger.Warn("protocol RA certificates are not in the inventory yet; retrying", slog.String("error", recordErr.Error()))
				warned = true
			}
		} else {
			warned = false
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			if _, err := s.protoRA.ensure(ctx); err != nil && ctx.Err() == nil {
				if s.logger != nil {
					s.logger.Warn("protocol RA identity check failed; the current identity stays in use", slog.String("error", err.Error()))
				}
			}
			s.observeProtocolRA()
		}
	}
}

// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/credentials"

	boundary "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// (crypto/tls is already imported above for the ClientCertSource/credentials path;
// PeerCertInfoFromTLS reuses it to read a verified peer connection state.)

// This file adds the agent side of mutual TLS, inside the AN-3 crypto boundary:
// an agent generates its key here and never exports it — only a CSR crosses the
// wire — and the control plane signs that CSR. AgentIdentity holds the local key
// plus its issued certificate, presents it for handshakes (a ClientCertSource),
// and persists/reloads it so an agent survives restarts.

// AgentIdentity is an agent's local key plus its issued client certificate. The
// private key is generated and held here and never leaves the boundary.
type AgentIdentity struct {
	commonName string
	key        *ecdsa.PrivateKey
	chainPEM   []byte
	chainDER   [][]byte
	leaf       *x509.Certificate
}

// GenerateAgentKey generates a fresh local key for an agent identity (no
// certificate yet — call CSR, have it signed, then UseCertificate).
func GenerateAgentKey(commonName string) (*AgentIdentity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &AgentIdentity{commonName: commonName, key: key}, nil
}

// CSR returns a PKCS#10 certificate request (DER) for this identity's key. Only
// the CSR — carrying the public key, never the private key — is sent to the CA.
func (a *AgentIdentity) CSR() ([]byte, error) {
	if a == nil || a.key == nil {
		return nil, errors.New("mtls: agent identity is destroyed")
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: a.commonName},
	}, a.key)
}

// UseCertificate adopts the certificate chain (PEM) the CA issued for this
// identity's CSR, after verifying the leaf carries this identity's public key.
func (a *AgentIdentity) UseCertificate(chainPEM []byte) error {
	if a == nil || a.key == nil {
		return errors.New("mtls: agent identity is destroyed")
	}
	var ders [][]byte
	rest := chainPEM
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			ders = append(ders, block.Bytes)
		}
		rest = r
	}
	if len(ders) == 0 {
		return errors.New("mtls: certificate chain has no certificates")
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		return fmt.Errorf("mtls: parse issued leaf: %w", err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&a.key.PublicKey) {
		return errors.New("mtls: issued certificate does not match the agent's key")
	}
	a.chainPEM = append([]byte(nil), chainPEM...)
	a.chainDER = ders
	a.leaf = leaf
	return nil
}

// ClientCertificate implements ClientCertSource, presenting this identity's
// certificate for a TLS handshake.
func (a *AgentIdentity) ClientCertificate() (*tls.Certificate, error) {
	if a == nil || a.key == nil {
		return nil, errors.New("mtls: agent identity is destroyed")
	}
	if a.leaf == nil {
		return nil, errors.New("mtls: agent identity has no certificate yet")
	}
	return &tls.Certificate{Certificate: a.chainDER, PrivateKey: a.key, Leaf: a.leaf}, nil
}

// CommonName is the identity's subject common name.
func (a *AgentIdentity) CommonName() string { return a.commonName }

// Serial is the issued certificate's serial number in hex (empty if unissued).
func (a *AgentIdentity) Serial() string {
	if a.leaf == nil {
		return ""
	}
	return a.leaf.SerialNumber.Text(16)
}

// Roles is the capability grant this identity's certificate carries (epic A2).
// An agent reads it to know what it is: a host agent asks for host work, a relay
// asks for relay work. It is the same value the control plane reads off the
// presented certificate, so the two cannot disagree — and an agent that asked for
// more than its certificate carries would simply be handed nothing.
//
// An unissued identity, or one whose certificate predates roles, reports host.
func (a *AgentIdentity) Roles() []string {
	if a.leaf == nil {
		return []string{AgentRoleHost}
	}
	roles, err := AgentRolesFromClientCert(a.leaf.Raw)
	if err != nil {
		return []string{AgentRoleHost}
	}
	return roles
}

// CertificateDER is the issued leaf certificate (DER), or nil before issuance.
//
// It is what a receipt is verified against (epic A1) — the public half, which
// is the only half anyone but this identity ever needs.
func (a *AgentIdentity) CertificateDER() []byte {
	if a.leaf == nil {
		return nil
	}
	return append([]byte(nil), a.leaf.Raw...)
}

// TenantID is the tenant this identity's certificate attributes it to, read
// from the SPIFFE SAN.
//
// An agent needs this to sign a job receipt (epic A1), and it must come from
// the certificate rather than from the agent's config file: the server rebuilds
// the signed statement from the certificate it verified, so a config-supplied
// tenant that disagrees would produce a receipt that never verifies — and,
// worse, an agent that believes it is signing for a tenant it was not issued
// for. Empty for an unissued identity; a caller signing with an unissued
// identity has nothing to sign with either.
func (a *AgentIdentity) TenantID() string {
	if a.leaf == nil {
		return ""
	}
	tenantID, err := TenantFromClientCert(a.leaf.Raw)
	if err != nil {
		return ""
	}
	return tenantID
}

// NotAfter is the issued certificate's expiry.
func (a *AgentIdentity) NotAfter() time.Time {
	if a.leaf == nil {
		return time.Time{}
	}
	return a.leaf.NotAfter
}

// CertificatePEM returns the issued certificate chain (PEM).
func (a *AgentIdentity) CertificatePEM() []byte { return a.chainPEM }

// Save persists the private key (0600) and certificate chain to keyPath and
// certPath. The key stays on the host; it is never transmitted.
//
// Each file is replaced as a whole, the certificate first. If SaveNext kept this key
// before its certificate was asked for, a save that stops between the two is finished by
// FinishAgentIdentitySave.
func (a *AgentIdentity) Save(keyPath, certPath string) error {
	keyPEM, err := a.keyPEM()
	if err != nil {
		return err
	}
	defer wipeBytes(keyPEM)
	if err := replaceFile(certPath, a.chainPEM, 0o644); err != nil {
		return fmt.Errorf("mtls: write certificate: %w", err)
	}
	if err := writePrivateKeyFile(keyPath, keyPEM); err != nil {
		return fmt.Errorf("mtls: write key: %w", err)
	}
	if err := os.Remove(nextIdentityPath(keyPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("mtls: remove the request that is done: %w", err)
	}
	return nil
}

func (a *AgentIdentity) keyPEM() ([]byte, error) {
	if a == nil || a.key == nil {
		return nil, errors.New("mtls: agent identity is destroyed")
	}
	der, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// nextIdentityPath is where a new key waits for its certificate.
func nextIdentityPath(keyPath string) string { return keyPath + ".next" }

// SaveNext keeps a new key and the exact CSR made with it beside keyPath (0600), before
// the CSR is sent. The control plane signs one CSR for each certificate it renews, so an
// agent that restarts without its answer has to ask with the same one.
func (a *AgentIdentity) SaveNext(keyPath string, csrDER []byte) error {
	keyPEM, err := a.keyPEM()
	if err != nil {
		return err
	}
	defer wipeBytes(keyPEM)
	request := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	content := make([]byte, 0, len(keyPEM)+len(request))
	content = append(append(content, keyPEM...), request...)
	defer wipeBytes(content)
	if err := writePrivateKeyFile(nextIdentityPath(keyPath), content); err != nil {
		return fmt.Errorf("mtls: save the next key: %w", err)
	}
	return nil
}

// LoadNextAgentIdentity returns the key and CSR that SaveNext kept, or nothing when no
// request is open.
func LoadNextAgentIdentity(commonName, keyPath string) (*AgentIdentity, []byte, error) {
	key, rest, err := loadAgentKey(nextIdentityPath(keyPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := requestOf(key, commonName, rest)
	if err != nil {
		wipeAgentKey(key)
		return nil, nil, fmt.Errorf("mtls: %s: %w", nextIdentityPath(keyPath), err)
	}
	return &AgentIdentity{commonName: commonName, key: key}, csrDER, nil
}

func requestOf(key *ecdsa.PrivateKey, commonName string, requestPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(requestPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("no certificate request follows the key")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if pub, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) || csr.Subject.CommonName != commonName {
		return nil, errors.New("the certificate request is for another agent")
	}
	return block.Bytes, csr.CheckSignature()
}

// FinishAgentIdentitySave completes a Save that wrote the certificate and stopped before
// its key. Otherwise it changes nothing.
func FinishAgentIdentitySave(commonName, keyPath, certPath string) error {
	next, _, err := LoadNextAgentIdentity(commonName, keyPath)
	if err != nil || next == nil {
		return err
	}
	defer next.Destroy()
	chainPEM, err := os.ReadFile(certPath) // #nosec G304 -- operator-configured certificate path from deployment config (CWE-22)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if next.UseCertificate(chainPEM) != nil {
		return nil // the certificate belongs to the key beside it: the request is still open
	}
	return next.Save(keyPath, certPath)
}

// replaceFile puts content at path in one step, so a full disk or a crash leaves the
// previous file.
func replaceFile(path string, content []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(mode); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// writePrivateKeyFile writes the key so that no other account can read it at
// any moment. A Unix file mode does that at creation. On Windows a mode means
// nothing and a new file takes its directory's access list, so the key is
// written under a temporary name, closed to everyone but this account, Local
// System and Administrators, and only then given its real name (N0001).
func writePrivateKeyFile(keyPath string, keyPEM []byte) error {
	if runtime.GOOS != "windows" {
		// A new private file renamed over keyPath: an existing file's looser
		// mode or other owner is replaced, not inherited, and a symlink at
		// keyPath is replaced, not followed (C0539).
		tmp, err := os.CreateTemp(filepath.Dir(keyPath), ".agent-key-*") // created 0600, O_EXCL
		if err != nil {
			return err
		}
		name := tmp.Name()
		defer func() { _ = os.Remove(name) }()
		if _, err := tmp.Write(keyPEM); err != nil {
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
		return os.Rename(name, keyPath)
	}
	tmp, err := os.CreateTemp(filepath.Dir(keyPath), ".agent-key-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	// Close the file to other accounts before the key is written into it.
	if err := secretfile.SecurePrivateFile(name); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(keyPEM); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, keyPath)
}

// loadAgentKey reads a private key that Save or SaveNext wrote, and a copy of whatever
// follows it in the file.
func loadAgentKey(keyPath string) (key *ecdsa.PrivateKey, rest []byte, err error) {
	if runtime.GOOS == "windows" {
		// A key other accounts can read or replace is not this agent's
		// identity any more. Unix deployments keep their documented modes.
		if private, err := secretfile.IsPrivate(keyPath); err != nil {
			return nil, nil, err
		} else if !private {
			return nil, nil, fmt.Errorf("mtls: stored key %s is open to other accounts or owned by one; restrict it to Local System and Administrators", keyPath)
		}
	}
	if runtime.GOOS != "windows" {
		// C0539: the key is a regular file, not a link, that other accounts
		// cannot read or change. Group read (a Kubernetes fsGroup volume) stays.
		info, err := os.Lstat(keyPath)
		if err != nil {
			return nil, nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("mtls: stored key %s is not a regular file", keyPath)
		}
		if info.Mode().Perm()&0o027 != 0 {
			return nil, nil, fmt.Errorf("mtls: stored key %s is readable by other accounts or writable by its group (mode %04o); restrict it with chmod 600", keyPath, info.Mode().Perm())
		}
	}
	keyPEM, err := os.ReadFile(keyPath) // #nosec G304 -- operator-configured certificate/key path from deployment config (CWE-22)
	if err != nil {
		return nil, nil, err
	}
	defer wipeBytes(keyPEM)
	block, rest := pem.Decode(keyPEM)
	if block == nil {
		return nil, nil, errors.New("mtls: stored key is not PEM")
	}
	defer wipeBytes(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("mtls: parse stored key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("mtls: stored key is not an ECDSA key")
	}
	return key, bytes.Clone(rest), nil
}

// LoadAgentIdentity reloads an identity persisted by Save. It is how an agent
// resumes after a restart without re-bootstrapping.
func LoadAgentIdentity(commonName, keyPath, certPath string) (*AgentIdentity, error) {
	key, _, err := loadAgentKey(keyPath)
	if err != nil {
		return nil, err
	}
	chainPEM, err := os.ReadFile(certPath) // #nosec G304 -- operator-configured certificate/key path from deployment config (CWE-22)
	if err != nil {
		wipeAgentKey(key)
		return nil, err
	}
	a := &AgentIdentity{commonName: commonName, key: key}
	if err := a.UseCertificate(chainPEM); err != nil {
		a.Destroy()
		return nil, err
	}
	return a, nil
}

// IssuedUnder reports whether a certificate in bundlePEM signed this identity's own one. A
// CA that was renewed for the same key counts: what matters is the key that signed.
func (a *AgentIdentity) IssuedUnder(bundlePEM []byte) bool {
	if a == nil || a.leaf == nil {
		return false
	}
	for block, rest := pem.Decode(bundlePEM); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err == nil && ca.CheckSignature(a.leaf.SignatureAlgorithm, a.leaf.RawTBSCertificate, a.leaf.Signature) == nil {
			return true
		}
	}
	return false
}

// Destroy zeroes the client private scalar and releases the certificate copies.
// It is idempotent. Short-lived upstream-CA clients call this after their final
// TLS connection is closed so an mTLS credential is not retained in heap memory.
func (a *AgentIdentity) Destroy() {
	if a == nil {
		return
	}
	wipeAgentKey(a.key)
	a.key = nil
	wipeBytes(a.chainPEM)
	for _, der := range a.chainDER {
		wipeBytes(der)
	}
	a.chainPEM = nil
	a.chainDER = nil
	a.leaf = nil
}

func wipeAgentKey(key *ecdsa.PrivateKey) {
	boundary.WipeECDSAPrivateKey(key)
}

func wipeBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
	runtime.KeepAlive(value)
}

// SignClientCSR signs a PKCS#10 CSR as a short-lived agent client certificate
// (ClientAuth), valid for ttl, and returns the chain (leaf + CA) in PEM. The
// CA never sees the agent's private key — only its CSR.
func (c *CA) SignClientCSR(csrDER []byte, ttl time.Duration) ([]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse csr: %w", err)
	}
	if err := boundary.ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("mtls: csr signature: %w", err)
	}
	if err := boundary.RefuseWeakSubjectKey(csr.RawSubjectPublicKeyInfo); err != nil {
		return nil, fmt.Errorf("mtls: agent CSR: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		NotBefore:             boundary.IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, csr.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("mtls: sign client csr: %w", err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	out = append(out, c.BundlePEM()...)
	return out, nil
}

// tenantTrustDomain is the DNS-shaped SPIFFE trust domain under which agent
// identities are stamped with their authorizing tenant. It is a reserved example
// domain so the default URI SAN is RFC 5280-lintable without claiming a public
// production domain.
const tenantTrustDomain = "trstctl.example"

// AgentSPIFFEID is the SPIFFE ID stamped into an agent's client certificate for
// tenant tenantID and the agent's common name cn:
//
//	spiffe://trstctl.example/tenant/<tenantID>/agent/<cn>
//
// The tenant segment is what lets the mTLS consumer derive the tenant from the
// certificate itself rather than trusting a client-supplied header (WIRE-003).
func AgentSPIFFEID(tenantID, cn string) string {
	return (&url.URL{
		Scheme: "spiffe",
		Host:   tenantTrustDomain,
		Path:   "/tenant/" + tenantID + "/agent/" + cn,
	}).String()
}

// SignClientCSRWithTenant signs a PKCS#10 CSR as a short-lived agent client
// certificate (ClientAuth), exactly like SignClientCSR, but ADDITIONALLY stamps
// the authorizing tenant into the certificate as a SPIFFE URI SAN
// (spiffe://trstctl.example/tenant/<tenantID>/agent/<cn>). The SAN is set by the CA from
// the redeemed token's tenant — NOT from the CSR — so a holder of a tenant-A
// token can never obtain a certificate attributed to tenant B even by crafting
// the CSR. The common name still comes from the CSR's subject, but tenant
// attribution does not (WIRE-003 / AN-1). An empty tenantID is rejected — this
// signing path must always carry tenant attribution.
func (c *CA) SignClientCSRWithTenant(
	csrDER []byte,
	tenantID string,
	roles []string,
	ttl time.Duration,
	authorityURIs ...string,
) ([]byte, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("mtls: refusing to sign agent CSR without a tenant attribution")
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse csr: %w", err)
	}
	if err := boundary.ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("mtls: csr signature: %w", err)
	}
	if err := boundary.RefuseWeakSubjectKey(csr.RawSubjectPublicKeyInfo); err != nil {
		return nil, fmt.Errorf("mtls: agent CSR: %w", err)
	}
	// The CN becomes a PATH SEGMENT of the SPIFFE ID below, and capability roles
	// are encoded as further segments of that same path. A CN of
	// "agent1/role/network" therefore produced
	// spiffe://…/agent/agent1/role/network, which AgentRolesFromClientCert reads
	// back as a `network` grant — an agent could self-grant relay capability by
	// choosing its own CSR subject. Roles come from the caller's grant, never
	// the CSR (see below); this is what makes that true.
	if err := ValidateAgentCommonName(csr.Subject.CommonName); err != nil {
		return nil, err
	}
	spiffeURI, err := url.Parse(AgentSPIFFEID(tenantID, csr.Subject.CommonName))
	if err != nil {
		return nil, fmt.Errorf("mtls: build tenant SPIFFE ID: %w", err)
	}
	// Capability SANs come from the caller's grant, never the CSR (epic A2). An
	// unknown role is refused rather than stamped: a certificate carrying a role
	// nothing reads is worse than no role at all, because it reads as a grant.
	uris := []*url.URL{spiffeURI}
	for _, role := range NormalizeAgentRoles(roles) {
		roleURI, rerr := url.Parse(AgentRoleSPIFFEID(tenantID, csr.Subject.CommonName, role))
		if rerr != nil {
			return nil, fmt.Errorf("mtls: build agent role SPIFFE ID: %w", rerr)
		}
		uris = append(uris, roleURI)
	}
	for _, role := range roles {
		if strings.TrimSpace(role) != "" && !ValidAgentRole(role) {
			return nil, fmt.Errorf("mtls: refusing to stamp unknown agent role %q", role)
		}
	}
	// These identifiers come from the enrollment authority, never the CSR.
	for _, raw := range authorityURIs {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" {
			return nil, errors.New("mtls: invalid authority URI")
		}
		uris = append(uris, u)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: csr.Subject.CommonName},
		URIs:                  uris,
		NotBefore:             boundary.IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, csr.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("mtls: sign client csr: %w", err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	out = append(out, c.BundlePEM()...)
	return out, nil
}

// TenantFromClientCert extracts the authorizing tenant id from an agent client
// certificate's SPIFFE URI SAN (the one SignClientCSRWithTenant stamps). It is how
// a future mTLS consumer derives the tenant from the presented certificate rather
// than a client-supplied header (WIRE-003). It returns an error if no
// spiffe://trstctl.example/tenant/<id>/... SAN is present.
func TenantFromClientCert(certDER []byte) (string, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", fmt.Errorf("mtls: parse client cert: %w", err)
	}
	for _, u := range cert.URIs {
		if u.Scheme != "spiffe" || u.Host != tenantTrustDomain {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
		if len(parts) >= 2 && parts[0] == "tenant" && parts[1] != "" {
			return parts[1], nil
		}
	}
	return "", errors.New("mtls: client certificate carries no tenant SPIFFE SAN")
}

// BundlePEM returns the CA certificate in PEM (the trust anchor an agent pins to
// verify the control plane, and the chain root of issued client certs).
func (c *CA) BundlePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})
}

// ServerCredentials issues a server certificate for dnsNames and returns gRPC
// transport credentials that present it and require client certs from this CA —
// so the control plane wires mutual TLS without naming crypto/* itself.
func (c *CA) ServerCredentials(dnsNames []string, ttl time.Duration) (credentials.TransportCredentials, error) {
	serverCert, err := c.IssueAgentControlPlaneServerCertificate(dnsNames, ttl)
	if err != nil {
		return nil, err
	}
	return ServerCredentials(serverCert, c.Pool()), nil
}

// SwappableSource is a ClientCertSource whose backing identity can be replaced
// atomically — so an agent's rotated certificate is presented on the next
// handshake without rebuilding the transport credentials.
type SwappableSource struct {
	mu  sync.Mutex
	cur ClientCertSource
}

// NewSwappableSource wraps an initial source.
func NewSwappableSource(initial ClientCertSource) *SwappableSource {
	return &SwappableSource{cur: initial}
}

// Set replaces the backing source.
func (s *SwappableSource) Set(src ClientCertSource) {
	s.mu.Lock()
	s.cur = src
	s.mu.Unlock()
}

// ClientCertificate returns the current source's certificate.
func (s *SwappableSource) ClientCertificate() (*tls.Certificate, error) {
	s.mu.Lock()
	src := s.cur
	s.mu.Unlock()
	if src == nil {
		return nil, errors.New("mtls: no client certificate source set")
	}
	return src.ClientCertificate()
}

// AgentControlPlaneServerURI marks the control plane's own agent-channel server
// certificate. A tenant gateway certificate carries its agent SPIFFE ID instead.
const AgentControlPlaneServerURI = "spiffe://trstctl/system/agent-channel"

// AgentCACommonName identifies the signer-custodied agent CA in a mixed
// operator bundle. Its HTTPS leaves need the control-plane role SAN.
const AgentCACommonName = "trstctl Agent CA"

// AgentClientCredentials builds gRPC client credentials for an agent from the
// control-plane CA certificate (PEM) and requires the control-plane role SAN.
func AgentClientCredentials(src ClientCertSource, serverCAPEM []byte, serverName string, pin *Pin) (credentials.TransportCredentials, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(serverCAPEM) {
		return nil, errors.New("mtls: no CA certificates in the provided PEM")
	}
	return credentials.NewTLS(agentServerTLSConfig(src, pool, serverName, pin)), nil
}

// WithRenewedCAs returns the trusted bundle with the later certificates that chainPEM
// carries for CAs the bundle already trusts. The control plane renews its agent CA's
// certificate for the same key, and an agent learns of it from the chain that comes with
// its own renewed certificate. A certificate of any other key or name is left out, so an
// agent never trusts a key that its operator did not give it.
func WithRenewedCAs(bundlePEM, chainPEM []byte) []byte {
	certificates := func(raw []byte) (out [][]byte) {
		for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
			if block.Type == "CERTIFICATE" {
				out = append(out, block.Bytes)
			}
		}
		return out
	}
	trusted := certificates(bundlePEM)
	extended := append([]byte(nil), bundlePEM...)
	for _, candidate := range certificates(chainPEM) {
		if slices.ContainsFunc(trusted, func(der []byte) bool { return bytes.Equal(der, candidate) }) ||
			!slices.ContainsFunc(trusted, func(der []byte) bool { return boundary.SameSelfSignedCA(der, candidate) == nil }) {
			continue
		}
		extended = append(extended, '\n')
		extended = append(extended, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: candidate})...)
	}
	return extended
}

func agentServerTLSConfig(src ClientCertSource, roots *x509.CertPool, name string, pin *Pin) *tls.Config {
	cfg := clientTLSConfig(src, roots, name, pin)
	prior := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if prior != nil {
			if err := prior(state); err != nil {
				return err
			}
		}
		if len(state.PeerCertificates) == 0 {
			return errors.New("mtls: agent channel has no server certificate")
		}
		for _, uri := range state.PeerCertificates[0].URIs {
			if uri.String() == AgentControlPlaneServerURI {
				return nil
			}
		}
		return errors.New("mtls: server certificate is not the control plane agent channel")
	}
	return cfg
}

// PeerCertInfo is the identity the control plane derives from an agent's VERIFIED
// mTLS client certificate on the served channel: the tenant (from the SPIFFE SAN),
// the agent common name, and the leaf serial — all read from the certificate the
// TLS stack already verified, never from a request field (WIRE-003/AN-1).
type PeerCertInfo struct {
	TenantID          string
	CommonName        string
	Serial            string
	FingerprintSHA256 string
	// NotAfter is when the certificate ends. A listener that admits an expired one for
	// its renewal (RenewingServerCertificate.RenewalCredentials) has to look at it.
	NotAfter time.Time
	// LeafDER is the verified leaf certificate (DER), so a caller can sign a renewal
	// CSR for the SAME tenant without re-extracting it.
	LeafDER []byte
	// Roles is the capability grant the presented certificate carries (epic A2).
	// It is what the served channel authorizes work against: an agent's roles are
	// read off the certificate an operator caused to be issued, not off anything
	// the agent says about itself at call time. A certificate with no role SAN
	// reads as host-only.
	Roles []string
}

// PeerCertInfoFromAuthInfo extracts the agent identity from a gRPC peer's AuthInfo
// (peer.Peer.AuthInfo). It asserts the AuthInfo is a TLS connection, reads the
// VERIFIED peer leaf (the server uses RequireAndVerifyClientCert, so the handshake
// already validated the chain), and returns the tenant (from the SPIFFE SAN), the
// agent common name, and the serial. It returns an error when the connection is not
// mTLS, presents no peer certificate, or the certificate carries no tenant SPIFFE
// SAN — so the served handler fails closed on anything that is not a tenant-
// attributed agent identity. It lives here so the agent service never imports
// crypto/tls or crypto/x509 itself (AN-3): the caller passes the opaque
// credentials.AuthInfo and gets back a plain struct.
func PeerCertInfoFromAuthInfo(authInfo credentials.AuthInfo) (PeerCertInfo, error) {
	tlsInfo, ok := authInfo.(credentials.TLSInfo)
	if !ok {
		return PeerCertInfo{}, errors.New("mtls: agent channel peer is not mutual TLS")
	}
	state := tlsInfo.State
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return PeerCertInfo{}, errors.New("mtls: no verified peer certificate on the agent channel")
	}
	return PeerCertInfoFromDER(state.PeerCertificates[0].Raw)
}

// PeerCertInfoFromDER derives the same agent identity from a verified leaf in DER
// form, for callers that hold the chain rather than a gRPC AuthInfo (the HTTP
// renewal listener reads mtls.VerifiedPeerCertsDERFromTLS). Both served renewal
// paths therefore identify an agent the same way.
func PeerCertInfoFromDER(der []byte) (PeerCertInfo, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return PeerCertInfo{}, fmt.Errorf("mtls: parse agent certificate: %w", err)
	}
	if err := ValidateAgentCommonName(leaf.Subject.CommonName); err != nil {
		return PeerCertInfo{}, err
	}
	tenantID, err := TenantFromClientCert(leaf.Raw)
	if err != nil {
		return PeerCertInfo{}, err
	}
	fingerprint, err := CertFingerprintSHA256(leaf.Raw)
	if err != nil {
		return PeerCertInfo{}, err
	}
	roles, err := AgentRolesFromClientCert(leaf.Raw)
	if err != nil {
		return PeerCertInfo{}, err
	}
	return PeerCertInfo{
		TenantID:          tenantID,
		CommonName:        leaf.Subject.CommonName,
		Serial:            leaf.SerialNumber.Text(16),
		FingerprintSHA256: fingerprint,
		NotAfter:          leaf.NotAfter,
		LeafDER:           leaf.Raw,
		Roles:             roles,
	}, nil
}

// VerifiedPeerCertsDERFromTLS extracts the DER chain from a net/http TLS state after
// mutual-TLS verification. It deliberately reads VerifiedChains, not
// PeerCertificates, so a raw client-supplied but untrusted certificate never becomes
// an enrollment credential. A stale/not-yet-valid leaf is rejected defensively even
// though a real TLS verifier would already exclude it from VerifiedChains.
func VerifiedPeerCertsDERFromTLS(state *tls.ConnectionState) ([][]byte, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil, errors.New("mtls: no verified peer certificate")
	}
	chain := state.VerifiedChains[0]
	leaf := chain[0]
	if leaf == nil {
		return nil, errors.New("mtls: verified peer certificate is empty")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, errors.New("mtls: verified peer certificate is expired or not yet valid")
	}
	out := make([][]byte, 0, len(chain))
	for _, cert := range chain {
		if cert == nil || len(cert.Raw) == 0 {
			return nil, errors.New("mtls: verified peer chain contains an empty certificate")
		}
		out = append(out, cert.Raw)
	}
	return out, nil
}

// LocalServerKey is a TLS server key the control plane generates locally for its
// agent-channel listener (WIRE-004). The key never leaves the process and is NOT a CA
// key (the agent CA key lives in the signer, AN-4); this is only the channel's
// server-cert key. The control plane generates it, has the AGENT CA sign its CSR (via
// crypto.SignServerCertFromCSR), then builds gRPC server credentials from the signed
// chain with Credentials. It exists so the agent channel's server-cert handling stays
// inside the AN-3 crypto boundary (the server package names no crypto/* symbol).
type LocalServerKey struct {
	key *ecdsa.PrivateKey
}

// NewLocalServerKey generates a fresh ECDSA P-256 server key.
func NewLocalServerKey() (*LocalServerKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &LocalServerKey{key: key}, nil
}

// CSR returns a PKCS#10 certificate request (DER) for this key, with the given common
// name and DNS SANs, for the agent CA to sign into a server certificate.
func (k *LocalServerKey) CSR(commonName string, dnsNames []string) ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: commonName},
		DNSNames: dnsNames,
	}, k.key)
}

// Credentials assembles gRPC SERVER transport credentials for the agent channel from
// the agent-CA-signed server chain (serverCertChainPEM, leaf||CA) plus this local key,
// REQUIRING + VERIFYING the agent's client certificate against the agent CA pool
// (agentCAPEM). TLS 1.3, AEAD-only (the package init guard enforces the cipher floor).
// The agent CA PRIVATE key never appears here — only the public CA cert (for the client
// trust pool) and this server's own local key. Fails closed on any malformed input.
func (k *LocalServerKey) Credentials(serverCertChainPEM, agentCAPEM []byte) (credentials.TransportCredentials, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.key)
	if err != nil {
		return nil, fmt.Errorf("mtls: marshal agent-channel server key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	cert, err := tls.X509KeyPair(serverCertChainPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("mtls: load agent-channel server certificate: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(agentCAPEM) {
		return nil, errors.New("mtls: agent CA PEM contains no certificates")
	}
	return ServerCredentials(cert, clientCAs), nil
}

// HTTPServerTLSConfig assembles the HTTPS server TLS config for the embedded-agent
// renewal listener from an agent-CA-signed server chain and the agent CA bundle. It
// is the HTTP analog of Credentials: TLS 1.3, RequireAndVerifyClientCert, and the
// agent CA as the only accepted client anchor.
func (k *LocalServerKey) HTTPServerTLSConfig(serverCertChainPEM, agentCAPEM []byte) (*tls.Config, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.key)
	if err != nil {
		return nil, fmt.Errorf("mtls: marshal agent HTTP renewal server key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	cert, err := tls.X509KeyPair(serverCertChainPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("mtls: load agent HTTP renewal server certificate: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(agentCAPEM) {
		return nil, errors.New("mtls: agent CA PEM contains no certificates")
	}
	return serverTLSConfig(cert, clientCAs), nil
}

// CertSerialHex returns the serial (lowercase hex) of a DER certificate — a boundary
// helper so a caller can read an issued cert's serial without importing crypto/x509
// (AN-3).
func CertSerialHex(certDER []byte) (string, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", fmt.Errorf("mtls: parse certificate: %w", err)
	}
	return cert.SerialNumber.Text(16), nil
}

// CertFingerprintSHA256 returns the lowercase hex SHA-256 fingerprint of a DER
// certificate — a boundary helper so served callers can key revocation by cert
// fingerprint without importing crypto/* (AN-3).
func CertFingerprintSHA256(certDER []byte) (string, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", fmt.Errorf("mtls: parse certificate: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// CertNotAfterUnix returns the NotAfter (unix seconds) of the first certificate in a
// PEM chain — a boundary helper so the agent channel can hand the agent its new leaf's
// expiry without importing crypto/x509 (AN-3).
func CertNotAfterUnix(chainPEM []byte) (int64, error) {
	der, err := FirstCertDER(chainPEM)
	if err != nil {
		return 0, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return 0, fmt.Errorf("mtls: parse certificate: %w", err)
	}
	return cert.NotAfter.Unix(), nil
}

// IsCSR reports whether der is a parseable PKCS#10 certificate request — used to
// assert that what an agent transmits during enrollment is a CSR, not a key.
func IsCSR(der []byte) bool {
	_, err := x509.ParseCertificateRequest(der)
	return err == nil
}

// CSRCommonName returns the subject common name of a PKCS#10 CSR (DER) — used by
// enrollment to check a CSR's identity against a token's allowed identity without
// importing crypto/x509 outside the boundary (AN-3).
func CSRCommonName(csrDER []byte) (string, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return "", fmt.Errorf("mtls: parse csr: %w", err)
	}
	return csr.Subject.CommonName, nil
}

// CSRMatchesAllowedIdentity reports whether a PKCS#10 CSR is pinned to exactly
// the allowed identity. The subject common name must match, and every requested
// identity SAN must also match. This lets enrollment reject a stolen bootstrap
// token holder that keeps the right CN but asks for rogue SANs.
func CSRMatchesAllowedIdentity(csrDER []byte, allowedIdentity string) (bool, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return false, fmt.Errorf("mtls: parse csr: %w", err)
	}
	if err := boundary.ValidateUntrustedPublicKey(csr.PublicKey); err != nil {
		return false, err
	}
	if err := csr.CheckSignature(); err != nil {
		return false, fmt.Errorf("mtls: csr signature: %w", err)
	}
	if csr.Subject.CommonName != allowedIdentity {
		return false, nil
	}
	for _, name := range csr.DNSNames {
		if name != allowedIdentity {
			return false, nil
		}
	}
	for _, email := range csr.EmailAddresses {
		if email != allowedIdentity {
			return false, nil
		}
	}
	for _, ip := range csr.IPAddresses {
		if ip.String() != allowedIdentity {
			return false, nil
		}
	}
	for _, uri := range csr.URIs {
		if uri.String() != allowedIdentity {
			return false, nil
		}
	}
	return true, nil
}

// FirstCertDER returns the DER of the first CERTIFICATE block in a PEM chain — the
// leaf the CA issued. It lets callers inspect the issued certificate (e.g. its
// tenant SPIFFE SAN via TenantFromClientCert) without importing encoding/pem or
// crypto/x509 themselves (AN-3).
func FirstCertDER(chainPEM []byte) ([]byte, error) {
	rest := chainPEM
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			return block.Bytes, nil
		}
		rest = r
	}
	return nil, errors.New("mtls: no CERTIFICATE block in PEM chain")
}

// LooksLikePrivateKey reports whether der parses as a private key — used to assert
// that a private key is never transmitted.
func LooksLikePrivateKey(der []byte) bool {
	if _, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return true
	}
	if _, err := x509.ParseECPrivateKey(der); err == nil {
		return true
	}
	// Also catch a PEM-wrapped key.
	if block, _ := pem.Decode(bytes.TrimSpace(der)); block != nil {
		return block.Type == "PRIVATE KEY" || block.Type == "EC PRIVATE KEY" || block.Type == "RSA PRIVATE KEY"
	}
	return false
}

// Agent roles (epic A2).
//
// An agent's capability has to live in its enrolled identity, not in a flag it
// passes at startup. A flag is something the agent chooses; a certificate is
// something an operator granted. The difference matters most for the network
// role, because a relay holds the credentials that drive appliances — an agent
// that could name itself a relay could name itself into a credential lease.
//
// The role travels as an ADDITIONAL SPIFFE URI SAN alongside the existing
// tenant identity:
//
//	spiffe://trstctl.example/tenant/<tenantID>/agent/<cn>          (identity)
//	spiffe://trstctl.example/tenant/<tenantID>/agent/<cn>/role/... (capability)
//
// Extending the identity SAN's own path would have changed how every already
// enrolled agent's certificate parses. A second SAN is additive: older parsers
// ignore it, and an agent presenting none is read as host-only — the
// conservative default, and the role every agent shipped before A2 actually had.
const (
	// AgentRoleHost executes work on the machine it runs on: deploy a credential
	// to this host's services, verify this host's listeners, restore this host's
	// predecessor bundle.
	AgentRoleHost = "host"
	// AgentRoleNetwork executes work against things in its network segment that
	// cannot run an agent themselves — load balancers, appliances, cloud
	// certificate stores — and probes endpoints from a client's vantage. It holds
	// redeemed appliance credentials, which is why granting it is a deliberate
	// operator act rather than a default.
	AgentRoleNetwork = "network"
	// AgentRoleObserver watches a mirrored or host interface and reports what
	// connections' handshakes state in the clear (X1). It sees which systems
	// talk to which, so granting it is a deliberate operator act, like network.
	AgentRoleObserver = "observer"
	// AgentRoleGateway serves brokered access sessions (A254): it holds the
	// upstream credential of each session it is handed, injects it and never
	// returns it, so clients reach a database or host without ever receiving
	// that credential. It sees every session's traffic, so granting it is a
	// deliberate operator act, like network.
	AgentRoleGateway = "gateway"
	// AgentRoleSessionObserver attaches probes to the TLS libraries on the
	// agent's own host and reports what each TLS handshake there negotiated,
	// with the peer's certificate (X5). It sees every process's connections and
	// needs BPF privileges, so granting it is a deliberate operator act, like
	// network.
	AgentRoleSessionObserver = "session-observer"
)

// AgentRoleSPIFFEID is the capability SAN for one role.
func AgentRoleSPIFFEID(tenantID, cn, role string) string {
	return (&url.URL{
		Scheme: "spiffe",
		Host:   tenantTrustDomain,
		Path:   "/tenant/" + tenantID + "/agent/" + cn + "/role/" + role,
	}).String()
}

// ValidAgentRole reports whether role is one this system grants. Anything else is
// refused at enrollment rather than stamped and puzzled over later.
func ValidAgentRole(role string) bool {
	switch strings.TrimSpace(role) {
	case AgentRoleHost, AgentRoleNetwork, AgentRoleObserver, AgentRoleGateway, AgentRoleSessionObserver:
		return true
	default:
		return false
	}
}

// NormalizeAgentRoles cleans an operator-supplied role list: trimmed, unique,
// known values only, in a stable order. An empty result means host-only, which is
// what an agent with no explicit grant gets.
func NormalizeAgentRoles(roles []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, role := range []string{AgentRoleHost, AgentRoleNetwork, AgentRoleObserver, AgentRoleGateway, AgentRoleSessionObserver} {
		for _, candidate := range roles {
			if strings.TrimSpace(candidate) == role && !seen[role] {
				seen[role] = true
				out = append(out, role)
			}
		}
	}
	return out
}

// AgentRolesFromClientCert reads the capability SANs off a verified agent
// certificate. A certificate carrying none yields host — every agent enrolled
// before roles existed did host work, and reading them as capability-less would
// strand a fleet mid-upgrade.
func AgentRolesFromClientCert(der []byte) ([]string, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse agent certificate: %w", err)
	}
	if err := ValidateAgentCommonName(cert.Subject.CommonName); err != nil {
		return nil, err
	}
	tenantID, err := TenantFromClientCert(der)
	if err != nil {
		return nil, err
	}
	rolePrefix := "/tenant/" + tenantID + "/agent/" + cert.Subject.CommonName + "/role/"
	var roles []string
	for _, uri := range cert.URIs {
		if uri == nil || uri.Scheme != "spiffe" || uri.Host != tenantTrustDomain {
			continue
		}
		if !strings.HasPrefix(uri.Path, rolePrefix) {
			continue
		}
		role := strings.TrimPrefix(uri.Path, rolePrefix)
		if ValidAgentRole(role) {
			roles = append(roles, strings.TrimSpace(role))
		}
	}
	if len(roles) == 0 {
		return []string{AgentRoleHost}, nil
	}
	return NormalizeAgentRoles(roles), nil
}

// AgentRolesFromCSR reads the capability SANs a renewal CSR asks for (A191).
// Roles are never taken from a CSR: the renewal signs the roles the agent holds
// or an operator granted it, and a CSR asking for any other role is refused
// (see AgentRolesBeyond). The agent's own CSR asks for none. Unknown role names
// are returned as they are, so the refusal can name them.
func AgentRolesFromCSR(csrDER []byte) ([]string, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse agent CSR: %w", err)
	}
	var roles []string
	for _, uri := range csr.URIs {
		if uri == nil || uri.Scheme != "spiffe" {
			continue
		}
		if _, role, found := strings.Cut(uri.Path, "/role/"); found && strings.TrimSpace(role) != "" {
			roles = append(roles, strings.TrimSpace(role))
		}
	}
	return roles, nil
}

// AgentRolesBeyond returns, sorted and once each, the requested roles that
// signed does not contain: what a renewal CSR asked for that the renewal is not
// giving the agent.
func AgentRolesBeyond(requested, signed []string) []string {
	var beyond []string
	for _, role := range requested {
		if !slices.Contains(signed, role) && !slices.Contains(beyond, role) {
			beyond = append(beyond, role)
		}
	}
	slices.Sort(beyond)
	return beyond
}

// ValidateNewAgentCommonName is ValidateAgentCommonName for an identity being
// created. It also refuses ':', the separator inventory keys join an agent name
// to a path or store kind with ("<agent>:<ref>"): a name containing it could
// be a prefix of, or collide with, another agent's keys (C0416, N0196). Agents
// already enrolled under such a name keep authenticating and renewing through
// ValidateAgentCommonName.
func ValidateNewAgentCommonName(cn string) error {
	if err := ValidateAgentCommonName(cn); err != nil {
		return err
	}
	if strings.Contains(cn, ":") {
		return fmt.Errorf("mtls: agent common name %q contains ':', which inventory keys use as a separator", cn)
	}
	// C0414: a new name is bounded and carries no invisible or bidirectional
	// formatting code points, so it cannot look like another host's name in
	// operator views. Names enrolled earlier keep working.
	if len(cn) > maxNewAgentCommonNameBytes {
		return fmt.Errorf("mtls: agent common name is longer than %d bytes", maxNewAgentCommonNameBytes)
	}
	if !utf8.ValidString(cn) {
		return errors.New("mtls: agent common name is not valid UTF-8")
	}
	for _, r := range cn {
		if unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) {
			return fmt.Errorf("mtls: agent common name %q contains an invisible or formatting character (U+%04X)", cn, r)
		}
	}
	return nil
}

// maxNewAgentCommonNameBytes is the longest DNS name; a new agent name needs no more.
const maxNewAgentCommonNameBytes = 253

// ValidateAgentCommonName rejects an agent subject that would change the STRUCTURE
// of the SPIFFE ID built from it, rather than merely naming the agent.
//
// The identity path is /tenant/<id>/agent/<cn>, and capabilities are additional
// segments under it, so any separator inside cn lets the subject forge segments
// the CA never granted. Percent, backslash and control characters are refused
// for the same reason: they can survive URL parsing into a different path than
// the one that was reviewed.
func ValidateAgentCommonName(cn string) error {
	trimmed := strings.TrimSpace(cn)
	if trimmed == "" {
		return errors.New("mtls: agent CSR has no common name")
	}
	if trimmed != cn {
		return fmt.Errorf("mtls: agent common name %q has leading or trailing space", cn)
	}
	if strings.ContainsAny(cn, "/\\%?#") {
		return fmt.Errorf("mtls: agent common name %q contains a path separator; "+
			"it would forge SPIFFE path segments such as /role/<capability>", cn)
	}
	for _, r := range cn {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("mtls: agent common name %q contains a control character", cn)
		}
	}
	return nil
}

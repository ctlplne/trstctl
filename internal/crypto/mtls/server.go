// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// ServerCert is a control-plane server's TLS material — its certificate and key,
// plus the PEM a client must trust to verify it. It is opaque to callers outside
// the crypto boundary, who use only ServeHTTPS and TrustPEM.
type ServerCert struct {
	cert tls.Certificate
	// reload is set for operator file-mode material: it hot-swaps a rotated
	// certificate/key pair via tls.Config.GetCertificate without a restart
	// (OPS-TLS-RELOAD-001). TrustPEM keeps the boot-time chain: file-mode
	// operators distribute trust out of band, so rotation does not mutate it.
	reload *reloadingServerCert
	// renewal is set for the built-in certificate; see RenewWhileServing.
	renewal *servedRenewal
	// TrustPEM is the certificate a client adds to its root pool to verify this
	// server (for an internal cert, the self-signed certificate itself; for a
	// file cert, the provided chain).
	TrustPEM []byte
	// AllowTLS12 lowers the served floor from TLS 1.3 to TLS 1.2 (operator
	// opt-in for device fleets whose stock enrollment clients cap at 1.2). False
	// keeps the TLS 1.3 floor. At 1.2 only AEAD suites are offered, so the
	// "never a non-AEAD cipher" guarantee (WIRE-008) holds.
	AllowTLS12 bool
	// RenewedFrom is set when loading a persisted self-signed certificate renewed it:
	// the previous one ends then. RenewalError says why one near its end was kept.
	RenewedFrom  time.Time
	RenewalError error
	// AddedNames are the required names the previous certificate lacked, when that is
	// why it was renewed.
	AddedNames []string
}

// tls12AEADSuites lists the only suites offered when an operator lowers the
// floor to TLS 1.2: ECDHE key exchange, AEAD record protection, nothing else.
// A function, not a package variable: nothing may mutate the set at runtime.
func tls12AEADSuites() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	}
}

// SelfSignedServerCert generates a self-signed server (ServerAuth) certificate
// covering the given hostnames and IPs, valid for ttl. It is the control plane's
// default TLS material when no operator certificate is configured, so the server
// is never plaintext out of the box; clients trust ServerCert.TrustPEM (suitable
// for evaluation / internal deployments).
func SelfSignedServerCert(hosts []string, ttl time.Duration) (*ServerCert, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	var dnsNames []string
	var ipAddrs []net.IP
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}
	cn := "trstctl"
	if len(hosts) > 0 {
		cn = hosts[0]
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             boundarycrypto.IssuanceNotBefore(now),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
		BasicConstraintsValid: true,
	}
	// Self-signed: the certificate is its own issuer and trust anchor.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &ServerCert{
		cert:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
		TrustPEM: certPEM,
	}, nil
}

// LoadOrCreateSelfSignedServerCert returns one stable internal-mode HTTPS
// identity from stateFile. The private key and certificate share one mode-0600
// PEM file so publication is one atomic filesystem operation: a restart can see
// the old complete identity or the new complete identity, never a mismatched
// cert/key pair. Existing malformed or over-permissive state fails closed and is
// never silently replaced, because a changed trust anchor must be an explicit
// operator decision.
//
// A certificate in the last twelfth of ttl, or past its end, is renewed for the same key
// and hosts: a server that starts with it would lose every client soon, or not start.
// ServerCert.RenewedFrom then says when the previous one ends, and clients that hold a
// copy of that need the new one.
//
// A certificate that lacks one of the required names is made again in the same way, and
// ServerCert.AddedNames says which. The other hosts come from the machine: a container's
// host name changes with every start, and must not change the certificate.
func LoadOrCreateSelfSignedServerCert(stateFile string, hosts []string, ttl time.Duration, required ...string) (*ServerCert, error) {
	hosts = append(slices.Clone(hosts), required...)
	stateFile = filepath.Clean(stateFile)
	if stateFile == "." || stateFile == string(filepath.Separator) {
		return nil, errors.New("mtls: persistent internal TLS state file is required")
	}
	// Two listeners of one server share the identity and may start at once.
	selfSignedServerState.Lock()
	defer selfSignedServerState.Unlock()
	// Replicas that share a volume, and the starts of one that overlap, are other processes.
	unlock, err := lockSelfSignedState(stateFile)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := os.Stat(stateFile); err == nil {
		current, err := loadSelfSignedServerState(stateFile)
		if err != nil {
			return current, err
		}
		added := slices.DeleteFunc(slices.Clone(required), func(name string) bool { return namesHost(current.cert.Leaf, name) })
		if len(added) == 0 && time.Until(current.cert.Leaf.NotAfter) > ttl/12 {
			return current, nil
		}
		renewed, err := renewSelfSignedServerState(stateFile, current, hosts, ttl)
		if err == nil && renewed.RenewalError == nil {
			renewed.AddedNames = added
		}
		return renewed, err
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("mtls: stat persistent internal TLS state: %w", err)
	}

	dir := filepath.Dir(stateFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mtls: create persistent internal TLS directory: %w", err)
	}
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		return nil, fmt.Errorf("mtls: secure persistent internal TLS directory: %w", err)
	}
	generated, err := SelfSignedServerCert(hosts, ttl)
	if err != nil {
		return nil, err
	}
	if leaf := generated.cert.Leaf; !time.Now().Before(leaf.NotAfter) {
		return nil, fmt.Errorf("mtls: a new internal TLS certificate is outside its validity window (%s to %s)", leaf.NotBefore.UTC(), leaf.NotAfter.UTC())
	}
	key, ok := generated.cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("mtls: generated internal TLS key is not ECDSA")
	}
	defer boundarycrypto.WipeECDSAPrivateKey(key)
	tmpName, err := stageSelfSignedServerState(dir, generated.TrustPEM, key)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(tmpName) }()
	// A hard link publishes the fully-written inode only if stateFile is still
	// absent. A concurrent first boot loses with EEXIST and loads the winner,
	// instead of two processes serving different certificates under one path.
	if err := os.Link(tmpName, stateFile); err != nil {
		if os.IsExist(err) {
			return loadSelfSignedServerState(stateFile)
		}
		return nil, fmt.Errorf("mtls: publish persistent internal TLS state: %w", err)
	}
	if err := syncStateDirectory(dir); err != nil {
		return nil, fmt.Errorf("mtls: sync persistent internal TLS directory: %w", err)
	}
	return loadSelfSignedServerState(stateFile)
}

var selfSignedServerState sync.Mutex

// selfSignedLockWait is how long a process waits for another that is making or renewing the
// certificate, and how old a lock must be to be taken for one that a crash left behind.
const selfSignedLockWait = 30 * time.Second

// lockSelfSignedState excludes the other processes that load or renew the certificate in stateFile,
// so that two of them never make a certificate each and leave the file holding one while the
// other serves its own.
func lockSelfSignedState(stateFile string) (func(), error) {
	dir := filepath.Dir(stateFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mtls: create persistent internal TLS directory: %w", err)
	}
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		return nil, fmt.Errorf("mtls: secure persistent internal TLS directory: %w", err)
	}
	lock := stateFile + ".lock"
	for deadline := time.Now().Add(selfSignedLockWait); ; {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- beside the operator-selected internal TLS state file (CWE-22)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(lock) }, nil
		}
		if !os.IsExist(err) {
			if _, statErr := os.Stat(stateFile); statErr == nil {
				return func() {}, nil // a folder that nobody can write, with a certificate to load
			}
			return nil, fmt.Errorf("mtls: lock persistent internal TLS state: %w", err)
		}
		if info, statErr := os.Stat(lock); statErr == nil && time.Since(info.ModTime()) > selfSignedLockWait {
			_ = os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("mtls: another process holds the persistent internal TLS state lock")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// namesHost reports whether the certificate carries the DNS name or IP address itself.
func namesHost(cert *x509.Certificate, host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return slices.ContainsFunc(cert.IPAddresses, ip.Equal)
	}
	return slices.Contains(cert.DNSNames, host)
}

// stageSelfSignedServerState writes a certificate and its key to a new private file in
// dir, for its caller to publish under the state file's name.
func stageSelfSignedServerState(dir string, certPEM []byte, key *ecdsa.PrivateKey) (staged string, err error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("mtls: marshal persistent internal TLS key: %w", err)
	}
	defer wipeBytes(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer wipeBytes(keyPEM)
	combined := append(append([]byte(nil), certPEM...), keyPEM...)
	defer wipeBytes(combined)

	tmp, err := os.CreateTemp(dir, ".internal-server-*.pem")
	if err != nil {
		return "", fmt.Errorf("mtls: create persistent internal TLS staging file: %w", err)
	}
	defer func() {
		if closeErr := tmp.Close(); err == nil && closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return "", err
	}
	if err := secretfile.SecurePrivateFile(tmp.Name()); err != nil {
		return "", err
	}
	if _, err := tmp.Write(combined); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	return tmp.Name(), tmp.Close()
}

// renewSelfSignedServerState replaces the certificate in stateFile with one that ends
// later, for the same key and name. If that fails, a current certificate that is still
// valid serves on.
func renewSelfSignedServerState(stateFile string, current *ServerCert, hosts []string, ttl time.Duration) (*ServerCert, error) {
	old := current.cert.Leaf
	failed := func(err error) (*ServerCert, error) {
		if time.Now().Before(old.NotAfter) {
			current.RenewalError = err
			return current, nil
		}
		return nil, fmt.Errorf("mtls: persistent internal TLS certificate is outside its validity window (%s to %s) and was not renewed: %w", old.NotBefore.UTC(), old.NotAfter.UTC(), err)
	}
	key, ok := current.cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return failed(errors.New("its key is not ECDSA"))
	}
	serial, err := randomSerial()
	if err != nil {
		return failed(err)
	}
	now := time.Now()
	next := *old
	next.SerialNumber, next.NotBefore, next.NotAfter = serial, boundarycrypto.IssuanceNotBefore(now), now.Add(ttl)
	for _, host := range hosts {
		if namesHost(&next, host) {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			next.IPAddresses = append(slices.Clone(next.IPAddresses), ip)
		} else {
			next.DNSNames = append(slices.Clone(next.DNSNames), host)
		}
	}
	if !next.NotAfter.After(old.NotAfter) || !next.NotAfter.After(now) {
		return failed(errors.New("a new certificate would not last longer"))
	}
	der, err := x509.CreateCertificate(rand.Reader, &next, &next, &key.PublicKey, key)
	if err != nil {
		return failed(err)
	}
	staged, err := stageSelfSignedServerState(filepath.Dir(stateFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key)
	if err != nil {
		return failed(err)
	}
	defer func() { _ = os.Remove(staged) }()
	if err := os.Rename(staged, stateFile); err != nil {
		return failed(err)
	}
	if err := syncStateDirectory(filepath.Dir(stateFile)); err != nil {
		return failed(err)
	}
	renewed, err := loadSelfSignedServerState(stateFile)
	if err != nil {
		return failed(err)
	}
	renewed.RenewedFrom = old.NotAfter
	return renewed, nil
}

// earlierServerTrust reports whether a trust file holds an earlier certificate of the
// same server: another self-signed certificate for the same key.
func earlierServerTrust(earlier, current []byte) bool {
	leaf := func(raw []byte) *x509.Certificate {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 {
			return nil
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
			return nil
		}
		return cert
	}
	was, is := leaf(earlier), leaf(current)
	return was != nil && is != nil && bytes.Equal(was.RawSubjectPublicKeyInfo, is.RawSubjectPublicKeyInfo) && was.NotAfter.Before(is.NotAfter)
}

// syncStateDirectory makes publication of the new state-file name durable.
// This local stdlib-only copy is intentional: packages inside internal/crypto
// cannot import a platform helper from outside the sacred crypto boundary.
func syncStateDirectory(path string) error {
	return syncMTLSDirectory(path)
}

// PublishServerTrust publishes a certificate-only PEM that clients can mount or
// copy without gaining access to the combined internal certificate/private-key
// state. Publication is atomic and idempotent. An existing different file fails
// closed because silently changing an explicitly pinned trust anchor would turn
// a deployment error into a certificate-verification bypass. The one exception is an
// earlier certificate for the same key, which a renewal replaces.
func PublishServerTrust(trustFile string, trustPEM []byte) error {
	trustFile = filepath.Clean(trustFile)
	if trustFile == "." || trustFile == string(filepath.Separator) {
		return errors.New("mtls: public internal TLS trust file is required")
	}
	if err := validateServerTrustPEM(trustPEM); err != nil {
		return err
	}
	replace := false
	validateExisting := func() error {
		info, err := os.Lstat(trustFile)
		if err != nil {
			return fmt.Errorf("mtls: inspect public internal TLS trust: %w", err)
		}
		if !info.Mode().IsRegular() {
			return errors.New("mtls: public internal TLS trust is not a regular file")
		}
		tamperSafe, err := secretfile.PublicFileTamperSafe(trustFile)
		if err != nil {
			return fmt.Errorf("mtls: inspect public internal TLS trust custody: %w", err)
		}
		if !tamperSafe {
			return errors.New("mtls: public internal TLS trust permissions allow untrusted mutation")
		}
		raw, err := os.ReadFile(trustFile) // #nosec G304 -- operator-selected public certificate path, validated as a regular file (CWE-22)
		if err != nil {
			return fmt.Errorf("mtls: read public internal TLS trust: %w", err)
		}
		if replace = earlierServerTrust(raw, trustPEM); replace || bytes.Equal(raw, trustPEM) {
			return nil
		}
		return errors.New("mtls: existing public internal TLS trust contains a different certificate")
	}
	if _, err := os.Lstat(trustFile); err == nil {
		if err := validateExisting(); err != nil || !replace {
			return err
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("mtls: inspect public internal TLS trust: %w", err)
	}

	dir := filepath.Dir(trustFile)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("mtls: create public internal TLS trust directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".internal-server-trust-*.crt")
	if err != nil {
		return fmt.Errorf("mtls: create public internal TLS trust staging file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	closeWithError := func(in error) error {
		if closeErr := tmp.Close(); in == nil {
			return closeErr
		}
		return in
	}
	if err := tmp.Chmod(0o644); err != nil {
		return closeWithError(err)
	}
	if err := secretfile.SecurePublicFile(tmpName); err != nil {
		return closeWithError(err)
	}
	if _, err := tmp.Write(trustPEM); err != nil {
		return closeWithError(err)
	}
	if err := tmp.Sync(); err != nil {
		return closeWithError(err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if replace {
		if err := os.Rename(tmpName, trustFile); err != nil {
			return fmt.Errorf("mtls: replace public internal TLS trust: %w", err)
		}
	} else if err := os.Link(tmpName, trustFile); err != nil {
		if os.IsExist(err) {
			return validateExisting()
		}
		return fmt.Errorf("mtls: publish public internal TLS trust: %w", err)
	}
	if err := syncStateDirectory(dir); err != nil {
		return fmt.Errorf("mtls: sync public internal TLS trust directory: %w", err)
	}
	return nil
}

func validateServerTrustPEM(trustPEM []byte) error {
	rest := trustPEM
	certificates := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return errors.New("mtls: public internal TLS trust contains malformed or trailing PEM data")
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("mtls: public internal TLS trust contains forbidden PEM block %q", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("mtls: parse public internal TLS certificate: %w", err)
		}
		certificates++
		rest = remaining
	}
	if certificates == 0 || strings.TrimSpace(string(trustPEM)) == "" {
		return errors.New("mtls: public internal TLS trust contains no certificate")
	}
	return nil
}

func loadSelfSignedServerState(stateFile string) (*ServerCert, error) {
	info, err := os.Stat(stateFile)
	if err != nil {
		return nil, fmt.Errorf("mtls: stat persistent internal TLS state: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("mtls: persistent internal TLS state is not a regular file")
	}
	private, err := secretfile.IsPrivate(stateFile)
	if err != nil {
		return nil, fmt.Errorf("mtls: inspect persistent internal TLS state custody: %w", err)
	}
	if !private {
		return nil, errors.New("mtls: persistent internal TLS state permissions are not private")
	}
	raw, err := os.ReadFile(stateFile) // #nosec G304 -- operator-selected internal TLS state path, validated as a private regular file (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("mtls: read persistent internal TLS state: %w", err)
	}
	defer wipeBytes(raw)
	cert, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse persistent internal TLS state: %w", err)
	}
	if len(cert.Certificate) != 1 {
		return nil, fmt.Errorf("mtls: persistent internal TLS state has %d certificates, want exactly one self-signed leaf", len(cert.Certificate))
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("mtls: parse persistent internal TLS certificate: %w", err)
	}
	if err := boundarycrypto.ValidateUntrustedPublicKey(leaf.PublicKey); err != nil {
		return nil, err
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		return nil, fmt.Errorf("mtls: persistent internal TLS certificate is not self-signed: %w", err)
	}
	hasServerAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			hasServerAuth = true
			break
		}
	}
	if !hasServerAuth {
		return nil, errors.New("mtls: persistent internal TLS certificate is not authorized for server authentication")
	}
	// Past its end it is renewed; before its start the clock is wrong.
	if time.Now().Before(leaf.NotBefore) {
		return nil, fmt.Errorf("mtls: persistent internal TLS certificate is outside its validity window (%s to %s)", leaf.NotBefore.UTC(), leaf.NotAfter.UTC())
	}
	cert.Leaf = leaf
	trustPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	return &ServerCert{cert: cert, TrustPEM: trustPEM}, nil
}

// ServerCertFromFiles loads an operator-provided server certificate chain and
// private key (PEM). It fails clearly when the files are missing or malformed,
// so a misconfiguration cannot silently fall back to plaintext.
func ServerCertFromFiles(certFile, keyFile string) (*ServerCert, error) {
	reload, err := newReloadingServerCert(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	chainPEM, err := os.ReadFile(certFile) // #nosec G304 -- operator-configured certificate/key path from deployment config (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("mtls: read server certificate: %w", err)
	}
	return &ServerCert{cert: *reload.current.Load(), reload: reload, TrustPEM: chainPEM}, nil
}

// MutualTLSServerListenerFromFiles wraps ln in a TLS 1.3 mutual-auth listener
// using operator-provided server material and a client CA. It keeps raw
// crypto/tls and crypto/x509 handling inside the AN-3 boundary while raw TCP
// protocols such as KMIP consume an ordinary net.Listener.
func MutualTLSServerListenerFromFiles(ln net.Listener, certFile, keyFile, clientCAFile string) (net.Listener, error) {
	return MutualTLSServerListenerFromFilesWithClientVerifier(ln, certFile, keyFile, clientCAFile, nil)
}

// MutualTLSServerListenerFromFilesWithClientVerifier also checks the verified
// client leaf on every handshake, including a resumed handshake. The caller
// supplies the current authorization/standing decision; TLS still verifies
// the chain first. A nil verifier preserves ordinary mutual-TLS behavior.
func MutualTLSServerListenerFromFilesWithClientVerifier(ln net.Listener, certFile, keyFile, clientCAFile string, verify func([]byte) error) (net.Listener, error) {
	reload, err := newReloadingServerCert(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	clientCAs, err := loadCAPool(clientCAFile)
	if err != nil {
		return nil, err
	}
	cfg := serverTLSConfig(*reload.current.Load(), clientCAs)
	cfg.Certificates = nil
	cfg.GetCertificate = reload.GetCertificate
	if verify != nil {
		prior := cfg.VerifyConnection
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if prior != nil {
				if err := prior(state); err != nil {
					return err
				}
			}
			if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
				return errors.New("mtls: verified client certificate missing")
			}
			return verify(state.PeerCertificates[0].Raw)
		}
		cfg.SessionTicketsDisabled = true
	}
	return tls.NewListener(ln, cfg), nil
}

// PeerCertificateDER returns the verified peer leaf certificate from a mutual-TLS
// connection. The TLS listener already performs chain validation; callers get only
// an opaque DER blob they can pass to their protocol authenticator.
func PeerCertificateDER(conn net.Conn) ([]byte, error) {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("mtls: connection is %T, not TLS", conn)
	}
	if err := tlsConn.Handshake(); err != nil {
		return nil, fmt.Errorf("mtls: handshake: %w", err)
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return nil, fmt.Errorf("mtls: no verified peer certificate")
	}
	return append([]byte(nil), state.PeerCertificates[0].Raw...), nil
}

// CurvePreferences returns the key-agreement groups offered by core served
// TLS paths. The hybrid post-quantum group X25519MLKEM768 comes first, so a
// peer that supports it (another trstctl process, OpenSSL 3.5+, current
// browsers) negotiates it; the classical groups stay for every other client.
// Go's FIPS 140-3 mode drops any group it does not approve on its own (B13-8).
func CurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
	}
}

// ServeHTTPS serves srv over ln using this server certificate. The control-plane /
// operator surface pins a TLS 1.3 floor — matching the agent transport's pinned
// TLS 1.3 (mtls.go) rather than the old TLS 1.2 default — so a credential control
// plane never negotiates a legacy version or a non-AEAD cipher (WIRE-008). TLS 1.3
// negotiates only AEAD suites by protocol, so an explicit CipherSuites allowlist
// is unnecessary at this floor.
// HSTS is emitted by the server's security-headers middleware over TLS (SEC-003),
// not here. It blocks like (*http.Server).ServeTLS and returns its error.
func (s *ServerCert) ServeHTTPS(srv *http.Server, ln net.Listener) error {
	srv.TLSConfig = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: CurvePreferences(),
	}
	if s.AllowTLS12 {
		srv.TLSConfig.MinVersion = tls.VersionTLS12
		srv.TLSConfig.CipherSuites = tls12AEADSuites()
	}
	s.present(srv.TLSConfig)
	return srv.ServeTLS(ln, "", "")
}

// ServedCertificate returns, as PEM, the certificate that the listener at addr presents now.
// It reads the certificate and sends nothing else, so it skips verification: the point is to
// learn what the listener serves, which a caller then pins or compares.
func ServedCertificate(addr string, timeout time.Duration) ([]byte, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		MinVersion: tls.VersionTLS12,
		// #nosec G402 -- reads the presented certificate of a local listener; no data is sent or trusted
		InsecureSkipVerify: true,
	})
	if err != nil {
		return nil, fmt.Errorf("mtls: read the certificate served at %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	peers := conn.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return nil, fmt.Errorf("mtls: %s presented no certificate", addr)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peers[0].Raw}), nil
}

// LoopbackProbeClient returns an HTTP client for the local liveness and
// readiness probes (the container check execs the binary, which has no shell or
// curl). It trusts exactly the certificate the listener serves — the first
// certificate in servedPEM, read from internal mode's published trust file or
// file mode's certificate file — and verifies it under a name the certificate
// carries (localhost, else its first DNS name, else its first IP address), so
// the probe needs no skipped verification. It carries no credential and reads no
// data.
func LoopbackProbeClient(timeout time.Duration, servedPEM []byte) (*http.Client, error) {
	var leaf *x509.Certificate
	for rest := servedPEM; leaf == nil; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, errors.New("mtls: the served certificate file holds no CERTIFICATE block")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("mtls: parse the served certificate: %w", err)
		}
		leaf = cert
	}
	name := probeServerName(leaf)
	if name == "" {
		return nil, errors.New("mtls: the served certificate names no host to verify")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12},
		},
	}, nil
}

// probeServerName is the name the probe verifies the pinned certificate under.
func probeServerName(cert *x509.Certificate) string {
	for _, name := range cert.DNSNames {
		if name == "localhost" {
			return name
		}
	}
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0]
	}
	if len(cert.IPAddresses) > 0 {
		return cert.IPAddresses[0].String()
	}
	return ""
}

// ServeMutualHTTPS is ServeHTTPS for a listener that admits only clients
// presenting a certificate chaining to clientCAs (RequireAndVerifyClientCert).
// It is for dedicated device listeners such as EST re-enrollment by client
// certificate; the main control-plane listener never requests a client
// certificate, so browsers are never prompted for one.
func (s *ServerCert) ServeMutualHTTPS(srv *http.Server, ln net.Listener, clientCAsDER [][]byte) error {
	return s.ServeMutualHTTPSObserved(srv, ln, clientCAsDER, nil)
}

// Why a presented client certificate was refused.
const (
	// ClientCertUnknownIssuer: no chain to a trusted CA.
	ClientCertUnknownIssuer = "unknown_issuer"
	// ClientCertExpired: the certificate or a CA above it is outside its dates.
	ClientCertExpired = "expired"
	// ClientCertOther: any other failure, such as a usage the certificate lacks.
	ClientCertOther = "other"
)

// ServeMutualHTTPSObserved is ServeMutualHTTPS that also reports a client
// certificate it refuses: observe gets the client's address without the port
// and one of the ClientCert reasons. A client that presents no certificate
// is refused as before and not reported, since it did not try to authenticate.
// observe runs inside the handshake, so it must not block.
func (s *ServerCert) ServeMutualHTTPSObserved(srv *http.Server, ln net.Listener, clientCAsDER [][]byte, observe func(source, reason string)) error {
	if len(clientCAsDER) == 0 {
		return errors.New("mtls: mutual HTTPS requires client trust anchors")
	}
	clientCAs := x509.NewCertPool()
	for i, der := range clientCAsDER {
		ca, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("mtls: parse client trust anchor %d: %w", i, err)
		}
		clientCAs.AddCert(ca)
	}
	base := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: CurvePreferences(),
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        clientCAs,
	}
	if s.AllowTLS12 {
		base.MinVersion = tls.VersionTLS12
		base.CipherSuites = tls12AEADSuites()
	}
	s.present(base)
	if observe != nil {
		// The library reports no refusal when it verifies the chain itself, so
		// the listener asks for any certificate and verifies it the same way.
		base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			source, _, _ := net.SplitHostPort(hello.Conn.RemoteAddr().String())
			conn := base.Clone()
			conn.GetConfigForClient = nil
			conn.ClientAuth = tls.RequireAnyClientCert
			// A resumed session would skip the check below.
			conn.SessionTicketsDisabled = true
			conn.NextProtos = []string{"h2", "http/1.1"}
			conn.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
				if err := verifyClientChain(raw, clientCAs); err != nil {
					observe(source, clientCertRefusalReason(err))
					return err
				}
				return nil
			}
			return conn, nil
		}
	}
	srv.TLSConfig = base
	return srv.ServeTLS(ln, "", "")
}

// verifyClientChain checks a presented chain as RequireAndVerifyClientCert does.
func verifyClientChain(raw [][]byte, roots *x509.CertPool) error {
	certs := make([]*x509.Certificate, 0, len(raw))
	for _, der := range raw {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return errors.New("mtls: no client certificate")
	}
	inter := x509.NewCertPool()
	for _, cert := range certs[1:] {
		inter.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

func clientCertRefusalReason(err error) string {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &unknown):
		return ClientCertUnknownIssuer
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return ClientCertExpired
	}
	return ClientCertOther
}

// ClientCertSourceFromDER builds a static client-certificate source from a DER
// certificate and its PKCS#8 private key, for clients that present an
// enrollment-CA leaf (for example an EST re-enrollment by client certificate).
func ClientCertSourceFromDER(certDER, keyPKCS8 []byte) (ClientCertSource, error) {
	key, err := x509.ParsePKCS8PrivateKey(keyPKCS8)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse client key: %w", err)
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse client certificate: %w", err)
	}
	return StaticSource(tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key, Leaf: leaf}), nil
}

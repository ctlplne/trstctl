// SPDX-License-Identifier: BUSL-1.1

// Package tlsprobe performs a non-invasive TLS handshake to obtain the
// certificate a server presents, for certificate discovery (F2, S6.1). It is
// part of the AN-3 crypto boundary — a subpackage of internal/crypto, so it
// alone may import crypto/tls — and returns the peer certificates as opaque DER
// bytes, so the network scanner that drives it imports no crypto/*.
//
// "Non-invasive" is the contract: Probe completes the TLS handshake and closes,
// sending no application-layer data. It never authenticates the certificate
// (InsecureSkipVerify) because the goal is to inventory whatever is served —
// including expired, self-signed, or otherwise invalid certificates — so it must
// never be used to establish a trusted connection.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"syscall"
	"time"
)

// DefaultTimeout is the maximum time one non-invasive TLS inventory handshake
// may occupy a worker. It is exported so plan previews can state the exact bound
// the probe enforces instead of duplicating a number in user-facing code.
const DefaultTimeout = 10 * time.Second

// TLSVersion13 is the wire version returned by a completed TLS 1.3 handshake.
const TLSVersion13 uint16 = tls.VersionTLS13

// TLSVersion12 is the last pre-TLS-1.3 wire version. Inventory can cap a
// second, read-only handshake at this version to find a compatibility path
// hidden by a successful TLS 1.3 negotiation.
const TLSVersion12 uint16 = tls.VersionTLS12

// CipherSuiteName renders a negotiated public wire identifier without moving
// crypto/tls imports across the AN-3 boundary.
func CipherSuiteName(id uint16) string { return tls.CipherSuiteName(id) }

// Result is the outcome of a probe.
type Result struct {
	// PeerCertificates is the certificate chain the server presented, DER-encoded,
	// leaf first.
	PeerCertificates [][]byte
	// TLSVersion is the negotiated TLS version (tls.VersionTLS12, etc.).
	TLSVersion uint16
	// CipherSuite and KeyExchangeGroup are the negotiated wire values. They
	// describe this handshake, not the listener's whole configured allowlist.
	CipherSuite      uint16
	KeyExchangeGroup string
	// SignatureScheme names the algorithm the server proved its key with. It is
	// set only when the built-in TLS 1.3 reader answered, because Go's own
	// client does not report it.
	SignatureScheme string
	// NegotiatedProtocol is the ALPN protocol, if any.
	NegotiatedProtocol string
	// ACMEIdentifier is the 32-byte digest carried in the leaf's id-pe-acmeIdentifier
	// extension (RFC 8737), or nil when absent. TLS-ALPN-01 validation compares it to
	// SHA-256 of the key authorization.
	ACMEIdentifier []byte
	// LocalAddress is the address and port that the connection came from, by
	// which a device on the way can be asked about it. Empty when the native
	// probe answered.
	LocalAddress string
}

type config struct {
	timeout             time.Duration
	dialer              *net.Dialer
	dialControl         func(network, address string, c syscall.RawConn) error
	alpn                []string
	serverName          string
	preHandshake        PreHandshake
	requiredHybridGroup bool
	maxVersion          uint16
}

// canReadPostQuantum reports whether a failed ordinary handshake may be
// retried with the built-in TLS 1.3 reader: only for a direct TLS 1.3 read
// that failed the way a missing signature algorithm looks, never after an
// application-level upgrade and never for the ACME validation protocol.
func (c *config) canReadPostQuantum(err error) bool {
	return c.preHandshake == nil && (c.maxVersion == 0 || c.maxVersion >= tls.VersionTLS13) &&
		!slices.Contains(c.alpn, ACMETLSALPNProto) && isMissingSignatureAlgorithm(err)
}

// WithDialControl sets the dialer's Control hook. It sees the exact address
// each connection is made to after name resolution, so a caller can refuse a
// non-public address without a resolve-then-dial race. A probe with a dial
// control never falls back to a native executable, which would dial outside it.
func WithDialControl(control func(network, address string, c syscall.RawConn) error) Option {
	return func(cfg *config) { cfg.dialControl = control }
}

// WithResolver makes the probe look names up with r instead of the system
// resolver.
func WithResolver(r *net.Resolver) Option {
	return func(cfg *config) {
		dialer := *cfg.dialer
		dialer.Resolver = r
		cfg.dialer = &dialer
	}
}

// WithRequiredHybridGroup offers only X25519MLKEM768. A successful handshake
// then proves the peer accepts that group rather than merely advertising it in
// a management API. It is intended for direct TLS 1.3 posture verification.
func WithRequiredHybridGroup() Option {
	return func(c *config) { c.requiredHybridGroup = true }
}

// WithMaxVersion caps the version offered by an inventory handshake. It does
// not change the default or the trust decision of an application client.
func WithMaxVersion(version uint16) Option {
	return func(c *config) { c.maxVersion = version }
}

// PreHandshake negotiates an application-level upgrade to TLS on the raw TCP
// connection before the ClientHello is sent (for example PostgreSQL's
// SSLRequest). It must consume exactly the bytes of that negotiation and return
// an error when the peer declines TLS.
type PreHandshake func(ctx context.Context, conn net.Conn) error

// WithPreHandshake runs an application-protocol negotiation (STARTTLS-style)
// on the raw connection before the TLS handshake. See PostgresSSLRequest.
func WithPreHandshake(negotiate PreHandshake) Option {
	return func(c *config) {
		c.preHandshake = negotiate
	}
}

// Option configures a probe.
type Option func(*config)

// Probe stages named by StageError.
const (
	StageDial      = "dial"
	StageNegotiate = "negotiate"
	StageHandshake = "handshake"
)

// StageError reports which stage of a probe failed so callers can tell an
// unreachable listener (dial) from one that is reachable but speaks a protocol
// that needs negotiation before TLS (handshake). Its text is stable:
// "tlsprobe: <stage> <addr>: <cause>".
type StageError struct {
	Stage string
	Addr  string
	Err   error
}

func (e *StageError) Error() string {
	return "tlsprobe: " + e.Stage + " " + e.Addr + ": " + e.Err.Error()
}

func (e *StageError) Unwrap() error { return e.Err }

// WithTimeout bounds the dial and handshake (default 10s).
func WithTimeout(d time.Duration) Option {
	return func(c *config) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithALPN offers the given ALPN protocols in the handshake (e.g. "acme-tls/1"
// for TLS-ALPN-01 validation). The negotiated protocol is reported in
// Result.NegotiatedProtocol.
func WithALPN(protos ...string) Option {
	return func(c *config) { c.alpn = protos }
}

// WithServerName overrides the address host used for SNI. Verification of a
// virtual host must ask the listener for the same certificate a real client
// would; recording an override only in the transcript while still sending the
// IP address would inspect the wrong virtual host.
func WithServerName(name string) Option {
	return func(c *config) { c.serverName = name }
}

// Probe dials addr (host:port), performs a TLS handshake to capture the
// presented certificate chain, and closes without sending application data. The
// host part of addr is sent as SNI. It returns an error if the address is
// malformed, the dial or handshake fails, or no certificate is presented.
func Probe(ctx context.Context, addr string, opts ...Option) (Result, error) {
	cfg := config{timeout: DefaultTimeout, dialer: &net.Dialer{}}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.dialControl != nil {
		dialer := *cfg.dialer
		dialer.Control = cfg.dialControl
		cfg.dialer = &dialer
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return Result{}, fmt.Errorf("tlsprobe: invalid address %q: %w", addr, err)
	}
	if cfg.serverName != "" {
		host = cfg.serverName
	}

	if cfg.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.timeout)
		defer cancel()
	}

	conn, err := cfg.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, &StageError{Stage: StageDial, Addr: addr, Err: err}
	}
	// The address actually connected to: the second attempt dials it again so
	// that a name is never looked up twice.
	remote := conn.RemoteAddr().String()
	defer func() { _ = conn.Close() }()

	if cfg.preHandshake != nil {
		if err := cfg.preHandshake(ctx, conn); err != nil {
			return Result{}, &StageError{Stage: StageNegotiate, Addr: addr, Err: err}
		}
	}

	// InsecureSkipVerify: we inventory whatever certificate is presented, valid or
	// not — this connection is never used to send or trust data.
	tlsConfig := &tls.Config{
		// An inventory probe must capture the presented certificate even when it
		// is expired/untrusted and sends no data.
		InsecureSkipVerify: true, // #nosec G402 -- discovery inventories whatever cert is served; the connection is never trusted and never carries data (CWE-295)
		ServerName:         host,
		// Detecting legacy TLS 1.0 is the purpose of this read-only inventory
		// probe; application clients still require TLS 1.2+.
		MinVersion: tls.VersionTLS10,
		MaxVersion: cfg.maxVersion,
		NextProtos: cfg.alpn,
	}
	if slices.Contains(cfg.alpn, ACMETLSALPNProto) {
		// RFC 8737 section 3: acme-tls/1 validation requires TLS 1.2 or newer.
		tlsConfig.MinVersion = tls.VersionTLS12
	}
	if cfg.requiredHybridGroup {
		tlsConfig.MinVersion = tls.VersionTLS13
		tlsConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	tlsConn := tls.Client(conn, tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if cfg.canReadPostQuantum(err) {
			if res, tryErr := probeTLS13(ctx, cfg.dialer, remote, host, cfg.alpn); tryErr == nil && (!cfg.requiredHybridGroup || res.KeyExchangeGroup == "X25519MLKEM768") {
				return res, nil
			}
		}
		return Result{}, &StageError{Stage: StageHandshake, Addr: addr, Err: err}
	}

	// Deliberately send no application data — the probe is non-invasive.
	state := tlsConn.ConnectionState()
	res := Result{TLSVersion: state.Version, CipherSuite: state.CipherSuite, NegotiatedProtocol: state.NegotiatedProtocol,
		LocalAddress: conn.LocalAddr().String()}
	if state.CurveID == tls.X25519MLKEM768 {
		res.KeyExchangeGroup = "X25519MLKEM768"
	}
	if cfg.requiredHybridGroup && res.KeyExchangeGroup != "X25519MLKEM768" {
		return Result{}, fmt.Errorf("tlsprobe: %s did not negotiate X25519MLKEM768", addr)
	}
	for _, c := range state.PeerCertificates {
		der := make([]byte, len(c.Raw))
		copy(der, c.Raw)
		res.PeerCertificates = append(res.PeerCertificates, der)
	}
	if len(res.PeerCertificates) == 0 {
		return Result{}, fmt.Errorf("tlsprobe: %s presented no certificate", addr)
	}
	if len(state.PeerCertificates) > 0 {
		res.ACMEIdentifier = acmeIdentifierFromCert(state.PeerCertificates[0])
	}
	return res, nil
}

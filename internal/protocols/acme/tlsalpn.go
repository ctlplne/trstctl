// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/netsec"
)

// ALPNProber performs a TLS-ALPN-01 probe of addr and returns the handshake
// result (the negotiated protocol and the leaf's acmeIdentifier). tlsprobe.Probe
// with the acme-tls/1 ALPN satisfies it; it is injectable so the validator can be
// tested against a loopback responder.
type ALPNProber func(ctx context.Context, addr string) (tlsprobe.Result, error)

// TLSALPN01Validator validates tls-alpn-01 challenges (RFC 8737): an ALPN
// "acme-tls/1" handshake on port 443 must present a certificate whose
// id-pe-acmeIdentifier extension equals the SHA-256 digest of the key
// authorization. It fails closed on any handshake error, a non-negotiated ALPN,
// a missing extension, or a digest mismatch.
type TLSALPN01Validator struct {
	Prober ALPNProber
}

// Validate performs the tls-alpn-01 check.
func (v TLSALPN01Validator) Validate(ctx context.Context, challengeType, domain, token, keyAuth string) error {
	if challengeType != ChallengeTLSALPN01 {
		return fmt.Errorf("acme: TLSALPN01Validator cannot validate %q", challengeType)
	}
	if strings.HasPrefix(domain, "*.") {
		return errors.New("acme: tls-alpn-01 cannot validate a wildcard identifier")
	}
	prober := v.Prober
	if prober == nil {
		prober = func(ctx context.Context, addr string) (tlsprobe.Result, error) {
			// Control runs after DNS resolution, before connect, so a public
			// identifier rebinding to an internal address is blocked too.
			return probeExactName(ctx, addr,
				tlsprobe.WithALPN(tlsprobe.ACMETLSALPNProto),
				tlsprobe.WithDialControl(netsec.SafeDialControl))
		}
	}
	addr := net.JoinHostPort(domain, "443")
	res, err := prober(ctx, addr)
	if err != nil {
		return tlsALPNValidationError{cause: err}
	}
	// C0449 (RFC 8737 section 3): acme-tls/1 over TLS 1.2 or newer, a leaf
	// whose only SAN is the identifier, and one critical acmeIdentifier.
	digest, err := res.CheckACMETLSALPN01(domain)
	if err != nil {
		return tlsALPNResponseError{fmt.Errorf("acme: tls-alpn-01: %w", err)}
	}
	if !bytes.Equal(digest, crypto.SHA256Sum([]byte(keyAuth))) {
		return tlsALPNResponseError{errors.New("acme: tls-alpn-01: acmeIdentifier mismatch")}
	}
	return nil
}

// probeExactName probes addr without the search domains of the machine and still
// sends the name as the client wrote it.
func probeExactName(ctx context.Context, addr string, opts ...tlsprobe.Option) (tlsprobe.Result, error) {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		opts = append(opts, tlsprobe.WithServerName(host))
	}
	return tlsprobe.Probe(ctx, netsec.ExactAddress(addr), opts...)
}

// tlsALPNResponseError marks a handshake that completed with the wrong content.
type tlsALPNResponseError struct{ error }

func (e tlsALPNResponseError) Unwrap() error { return e.error }

// The ACME problem detail must not turn a challenge into a port-state oracle.
// Keep the cause for errors.Is/log classification while exposing one stable
// client-facing sentence for closed, filtered, blocked, and TLS-speaking ports.
type tlsALPNValidationError struct{ cause error }

func (e tlsALPNValidationError) Error() string { return "acme: tls-alpn-01 validation failed" }
func (e tlsALPNValidationError) Unwrap() error { return e.cause }

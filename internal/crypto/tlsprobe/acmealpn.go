// SPDX-License-Identifier: BUSL-1.1

package tlsprobe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// ACMETLSALPNProto is the ALPN protocol a TLS-ALPN-01 validator negotiates
// (RFC 8737 §3).
const ACMETLSALPNProto = "acme-tls/1"

// idPeACMEIdentifier is the OID of the acmeIdentifier certificate extension
// (id-pe-acmeIdentifier, RFC 8737 §3): 1.3.6.1.5.5.7.1.31.
var idPeACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// acmeIdentifierFromCert returns the 32-byte digest carried in the cert's
// id-pe-acmeIdentifier extension, or nil if the extension is absent or malformed.
func acmeIdentifierFromCert(cert *x509.Certificate) []byte {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(idPeACMEIdentifier) {
			continue
		}
		var digest []byte
		if rest, err := asn1.Unmarshal(ext.Value, &digest); err != nil || len(rest) != 0 {
			return nil
		}
		return digest
	}
	return nil
}

// CheckACMETLSALPN01 applies the RFC 8737 section 3 certificate checks to the
// leaf this probe captured for identifier (a DNS name or an IP literal): the
// negotiated protocol is acme-tls/1 over TLS 1.2 or newer, the certificate has
// exactly one SAN entry and it equals the identifier, and the acmeIdentifier
// extension is present once, critical, and a 32-byte OCTET STRING. It returns
// that 32-byte digest for the caller to compare with SHA-256(keyAuthorization).
// An ACME validator must call it instead of reading Result.ACMEIdentifier.
func (r Result) CheckACMETLSALPN01(identifier string) ([]byte, error) {
	if r.NegotiatedProtocol != ACMETLSALPNProto {
		return nil, fmt.Errorf("tlsprobe: server did not negotiate %q", ACMETLSALPNProto)
	}
	if r.TLSVersion < tls.VersionTLS12 {
		return nil, errors.New("tlsprobe: acme-tls/1 requires TLS 1.2 or newer")
	}
	if len(r.PeerCertificates) == 0 {
		return nil, errors.New("tlsprobe: no certificate presented")
	}
	cert, err := x509.ParseCertificate(r.PeerCertificates[0])
	if err != nil {
		return nil, fmt.Errorf("tlsprobe: parse validation certificate: %w", err)
	}
	identifier = strings.TrimSuffix(identifier, ".")
	if n := len(cert.DNSNames) + len(cert.IPAddresses) + len(cert.EmailAddresses) + len(cert.URIs); n != 1 {
		return nil, errors.New("tlsprobe: validation certificate must carry exactly one SAN entry")
	}
	if ip := net.ParseIP(identifier); ip != nil {
		if len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(ip) {
			return nil, errors.New("tlsprobe: validation certificate SAN does not match the identifier")
		}
	} else if len(cert.DNSNames) != 1 || !strings.EqualFold(strings.TrimSuffix(cert.DNSNames[0], "."), identifier) {
		return nil, errors.New("tlsprobe: validation certificate SAN does not match the identifier")
	}
	var found []pkix.Extension
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(idPeACMEIdentifier) {
			found = append(found, ext)
		}
	}
	if len(found) != 1 {
		return nil, errors.New("tlsprobe: validation certificate must carry exactly one acmeIdentifier extension")
	}
	if !found[0].Critical {
		return nil, errors.New("tlsprobe: acmeIdentifier extension is not critical")
	}
	var digest []byte
	if rest, err := asn1.Unmarshal(found[0].Value, &digest); err != nil || len(rest) != 0 || len(digest) != 32 {
		return nil, errors.New("tlsprobe: acmeIdentifier is not a 32-byte OCTET STRING")
	}
	return bytes.Clone(digest), nil
}

// NewACMEALPNTestServer starts a TLS-ALPN-01 responder on a loopback port: on an
// "acme-tls/1" handshake it presents a self-signed certificate carrying the
// id-pe-acmeIdentifier extension set to digest (RFC 8737). It exists so the
// ACME TLS-ALPN-01 validator can be tested end-to-end against a real handshake
// without callers importing crypto/* (AN-3). The returned close function stops it.
func NewACMEALPNTestServer(digest []byte) (addr string, closeFn func(), err error) {
	return NewACMEALPNTestServerFor(digest, "acme.invalid", true)
}

// NewACMEALPNTestServerFor is NewACMEALPNTestServer with the certificate's
// single SAN dNSName and the acmeIdentifier criticality chosen by the caller,
// so a validator can be tested against conforming and non-conforming responders.
func NewACMEALPNTestServerFor(digest []byte, dnsName string, critical bool) (addr string, closeFn func(), err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	extVal, err := asn1.Marshal(digest)
	if err != nil {
		return "", nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "acme-tls-alpn-01"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{dnsName},
		ExtraExtensions: []pkix.Extension{
			{Id: idPeACMEIdentifier, Critical: critical, Value: extVal},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{ACMETLSALPNProto}}
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				tc := tls.Server(c, cfg)
				_ = tc.Handshake()
				_ = tc.Close()
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }, nil
}

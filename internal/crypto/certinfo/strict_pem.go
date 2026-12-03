// SPDX-License-Identifier: BUSL-1.1

package certinfo

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// CanonicalCertificatePEM accepts exactly one certificate in PEM and returns
// it re-encoded. Text before or after the envelope, PEM headers, a second
// block and any other block type are refused. A caller that writes a
// certificate somebody else supplied to a file uses the result, so the file
// holds the certificate and nothing the supplier chose around it.
func CanonicalCertificatePEM(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, errors.New("certinfo: expected one certificate PEM block and nothing before it")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certinfo: expected one certificate PEM block")
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("certinfo: certificate PEM headers are not accepted")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("certinfo: expected one certificate PEM block and nothing after it")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, errors.New("certinfo: the PEM block is not a parseable certificate")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}), nil
}

// CanonicalCertificateChainPEM re-encodes every certificate of a PEM chain and
// drops whatever else an issuer's response carried: headers and text between
// or around the blocks. A block that is not a parseable certificate is
// refused. An empty chain stays empty.
func CanonicalCertificateChainPEM(raw []byte) ([]byte, error) {
	var out []byte
	rest := raw
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			return out, nil
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("certinfo: a certificate chain holds only certificate PEM blocks")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, errors.New("certinfo: a chain PEM block is not a parseable certificate")
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		rest = next
	}
}

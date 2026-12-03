// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/md5" // #nosec G501 -- MD5 is the digest NTLM's MsvAvChannelBindings field is defined as (MS-NLMP 3.1.5.1.2); it identifies a certificate inside an already authenticated response and protects nothing by itself (CWE-328)
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"fmt"
)

// NTLMChannelBinding returns the value an NTLM client places in
// MsvAvChannelBindings when it authenticates over TLS to a server presenting
// certDER: the MD5 of a GSS channel-bindings structure whose application data
// is the RFC 5929 tls-server-end-point binding of that certificate. A server
// compares it with the value in a verified authenticate message to learn that
// the client saw this certificate, not a relaying host's.
func NTLMChannelBinding(certDER []byte) ([]byte, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse channel-binding certificate: %w", err)
	}
	// RFC 5929 section 4.1: the certificate's own signature hash, with MD5 and
	// SHA-1 replaced by SHA-256.
	var certHash []byte
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		sum := sha512.Sum384(cert.Raw)
		certHash = sum[:]
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		sum := sha512.Sum512(cert.Raw)
		certHash = sum[:]
	default:
		sum := sha256.Sum256(cert.Raw)
		certHash = sum[:]
	}
	application := append([]byte("tls-server-end-point:"), certHash...)
	// gss_channel_bindings_struct: initiator and acceptor address type and
	// length (all zero), then the application data length and bytes.
	bindings := make([]byte, 16, 20+len(application))
	bindings = binary.LittleEndian.AppendUint32(bindings, uint32(len(application))) // #nosec G115 -- a fixed label plus a digest of at most 64 bytes (CWE-190)
	bindings = append(bindings, application...)
	sum := md5.Sum(bindings) // #nosec G401 -- see the import: the protocol's defined digest, not an integrity control (CWE-328)
	return sum[:], nil
}

// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

// IsCertificateTrustFailure reports whether a connection ended because the
// peer's certificate did not pass the check of the connection: an issuer that
// is not trusted, a name that does not match, or a certificate that is expired
// or unusable. It says nothing about the peer's own error text.
func IsCertificateTrustFailure(err error) bool {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var verification *tls.CertificateVerificationError
	return errors.As(err, &unknown) || errors.As(err, &invalid) ||
		errors.As(err, &hostname) || errors.As(err, &verification)
}

// CertificateTrustReason says why a peer's certificate did not pass, in words
// for an operator, or "" when err is not such a failure. An issuer name is the
// peer's own text: it is quoted and cut short.
func CertificateTrustReason(err error) string {
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &unknown):
		issuer := ""
		if unknown.Cert != nil {
			issuer = unknown.Cert.Issuer.String()
		}
		if len(issuer) > 120 {
			issuer = strings.ToValidUTF8(issuer[:120], "")
		}
		return fmt.Sprintf("TLS: its certificate is issued by %q, which is not trusted here", issuer)
	case errors.As(err, &hostname):
		return "TLS: its certificate does not name this host"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "TLS: its certificate is expired or not yet valid"
	case IsCertificateTrustFailure(err):
		return "TLS: its certificate did not pass verification"
	}
	return ""
}

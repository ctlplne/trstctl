// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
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

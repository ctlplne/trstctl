// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// VerifyCertificateChainLinks checks a leaf-first chain's own structure (C0374):
// every certificate parses, the leaf is already valid at now, and each
// certificate is signed by the next, which must be a CA. It does not anchor
// the chain to a trust store; the operator decides which roots to trust.
func VerifyCertificateChainLinks(chainDER [][]byte, now time.Time) error {
	if len(chainDER) == 0 {
		return errors.New("crypto: the chain holds no certificate")
	}
	certs := make([]*x509.Certificate, len(chainDER))
	for i, der := range chainDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("crypto: certificate %d does not parse: %w", i, err)
		}
		certs[i] = cert
	}
	if now.Before(certs[0].NotBefore) {
		return fmt.Errorf("crypto: the leaf certificate is not valid until %s", certs[0].NotBefore.UTC().Format(time.RFC3339))
	}
	for i := 0; i+1 < len(certs); i++ {
		if !certs[i+1].IsCA {
			return fmt.Errorf("crypto: certificate %d is not a CA but is certificate %d's issuer", i+1, i)
		}
		if err := VerifyCertificateIssuedBy(certs[i], certs[i+1]); err != nil {
			return fmt.Errorf("crypto: certificate %d is not signed by certificate %d: %w", i, i+1, err)
		}
	}
	return nil
}

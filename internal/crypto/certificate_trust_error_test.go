// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
)

func TestIsCertificateTrustFailure(t *testing.T) {
	for name, err := range map[string]error{
		"unknown issuer": fmt.Errorf("connect: %w", x509.UnknownAuthorityError{}),
		"wrong name":     fmt.Errorf("connect: %w", x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{"other.example"}}, Host: "db.example"}),
		"expired":        fmt.Errorf("connect: %w", x509.CertificateInvalidError{Reason: x509.Expired}),
	} {
		if !IsCertificateTrustFailure(err) {
			t.Errorf("%s was not read as a trust failure", name)
		}
	}
	if IsCertificateTrustFailure(errors.New("connection refused")) || IsCertificateTrustFailure(nil) {
		t.Error("a failure that is no trust failure was read as one")
	}
}

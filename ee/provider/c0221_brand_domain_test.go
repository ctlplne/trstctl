// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"errors"
	"strings"
	"testing"
)

// TestC0221BrandDomainMustBeAPublicHostName proves a custom brand domain that is an IP
// literal, a single label, localhost-style, wildcarded or malformed is refused before any
// event is appended, while ordinary fully qualified names (and no domain) pass.
func TestC0221BrandDomainMustBeAPublicHostName(t *testing.T) {
	for _, bad := range []string{
		"localhost", "console", "127.0.0.1", "10.0.0.1", "0x7f.1", "[::1]", "::1", "a.localhost", "svc.local",
		"host.internal", "*.example.com", "a b.example.com", "host:8443", "host.example.com/path", "-a.example.com",
		"a..example.com", "example.com.", strings.Repeat("a", 64) + ".example.com", "ex_ample.com",
	} {
		if err := validateBrandDomain(bad); !errors.Is(err, ErrBrandDomainInvalid) {
			t.Errorf("validateBrandDomain(%q) = %v, want ErrBrandDomainInvalid", bad, err)
		}
	}
	for _, good := range []string{"", "certs.acme.example", "first.qa.test", "pki.acme.test", "xn--bcher-kva.example", "a-b.c-d.example.org"} {
		if err := validateBrandDomain(good); err != nil {
			t.Errorf("validateBrandDomain(%q) = %v, want nil", good, err)
		}
	}
}

// SPDX-License-Identifier: BUSL-1.1

package profile

import "testing"

// C0461: a suffix match is not enough; a DNS identity must be a hostname.
func TestC0461ProfileValidateRefusesNonHostnamesUnderSuffix(t *testing.T) {
	p := CertificateProfile{Name: "c0461", Version: 1, AllowedDNSSuffixes: []string{"allowed.example"}}
	if err := p.Validate(Request{KeyAlgorithm: "ECDSA", KeyBits: 256, DNSNames: []string{"host.allowed.example"}}); err != nil {
		t.Fatalf("plain hostname refused: %v", err)
	}
	for _, name := range []string{"victim.example\x00.allowed.example", "my host.allowed.example", "a.*.allowed.example"} {
		if err := p.Validate(Request{KeyAlgorithm: "ECDSA", KeyBits: 256, DNSNames: []string{name}}); err == nil {
			t.Errorf("%q admitted", name)
		}
	}
}

// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestPlatformPublicationOrigin(t *testing.T) {
	for _, value := range []string{"https://pki.example.test/", "http://127.0.0.1:17880"} {
		cfg, err := Load(func(k string) string {
			if k == "TRSTCTL_CA_PUBLICATION_BASE_URL" {
				return value
			}
			return ""
		})
		if err != nil || cfg.CA.PublicationBaseURL != value {
			t.Errorf("loading publication origin %q: %v", value, err)
		}
	}
	for _, value := range []string{
		"file:///issuer", "https://user:pass@pki.example.test", "http://pki.example.test/ca", "https://pki.example.test?",
		"https://pki.example.test#frag", "https://pki.example.test:65536", "http://", "https://pki.example.test:0",
		"https://pki.example.test/%2F", "http://☃.example.test", "https://pki.example.test\n",
	} {
		cfg := Default()
		cfg.CA.PublicationBaseURL = value
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "ca.publication_base_url") || strings.Contains(err.Error(), "user:pass") {
			t.Errorf("unsafe origin handling: %q: %v", value, err)
		}
	}
	for _, field := range []string{"issuer_urls", "crl_distribution_points", "ocsp_servers"} {
		cfg, err := Parse([]byte(`{"ca":{"publication_base_url":"https://status.example.test","` + field + `":["https://existing.example.test/x"]}}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "ca.publication_base_url") {
			t.Fatalf("ambiguous publisher for %s: %v", field, err)
		}
	}
}

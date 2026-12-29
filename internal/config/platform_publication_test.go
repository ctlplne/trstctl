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

func TestPublicationHTTPAddress(t *testing.T) {
	cfg, err := Load(func(k string) string {
		if k == "TRSTCTL_CA_PUBLICATION_HTTP_ADDR" {
			return ":8080"
		}
		return ""
	})
	if err != nil || cfg.CA.PublicationHTTPAddr != ":8080" {
		t.Fatalf("loaded %q, %v", cfg.CA.PublicationHTTPAddr, err)
	}
	for _, addr := range []string{":8080", "127.0.0.1:80", "[::1]:8080", "10.0.0.5:65535"} {
		cfg := Default()
		cfg.CA.PublicationHTTPAddr = addr
		if err := cfg.Validate(); err != nil {
			t.Errorf("%q refused: %v", addr, err)
		}
	}
	same := Default()
	same.CA.PublicationHTTPAddr = same.Server.Addr
	for _, cfg := range []*Config{same,
		{CA: CA{PublicationHTTPAddr: "8080"}}, {CA: CA{PublicationHTTPAddr: "http://127.0.0.1:8080"}}, {CA: CA{PublicationHTTPAddr: ":0"}},
		{CA: CA{PublicationHTTPAddr: ":70000"}}, {CA: CA{PublicationHTTPAddr: ":http"}}, {CA: CA{PublicationHTTPAddr: " :8080"}}} {
		if errs := validatePublicationHTTPAddr(cfg); len(errs) != 1 || !strings.Contains(errs[0].Error(), "ca.publication_http_addr") {
			t.Errorf("%q: %v, want one refusal naming the setting", cfg.CA.PublicationHTTPAddr, errs)
		}
	}
}

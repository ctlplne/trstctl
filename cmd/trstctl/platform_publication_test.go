// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestConfigSummaryNamesPlatformPublication(t *testing.T) {
	cfg := config.Default()
	if summary := configSummary(cfg); !strings.Contains(summary, "ca.publication: offline") || !strings.Contains(summary, "TRSTCTL_CA_PUBLICATION_BASE_URL") {
		t.Fatal("empty configuration hides the missing publication address")
	}
	cfg.CA.PublicationBaseURL = "https://status.example.test"
	if !strings.Contains(configSummary(cfg), "ca.publication: https://status.example.test") {
		t.Fatal("missing platform origin")
	}
	cfg.CA.PublicationBaseURL = ""
	cfg.CA.IssuerURLs = []string{"https://private.example.test/?secret=sensitive"}
	if summary := configSummary(cfg); strings.Contains(summary, "sensitive") || !strings.Contains(summary, "issuer=1 crl=0 ocsp=0") {
		t.Fatal("expected only the counts for custom publication addresses")
	}
}

func TestConfigSummaryNamesThePlainHTTPPublicationListener(t *testing.T) {
	cfg := config.Default()
	if strings.Contains(configSummary(cfg), "publication_http_addr") {
		t.Fatal("the summary names a listener that is off")
	}
	cfg.CA.PublicationHTTPAddr = ":8080"
	if summary := configSummary(cfg); !strings.Contains(summary, "ca.publication_http_addr: :8080 (plain HTTP, CRL, OCSP and CA certificates only)") ||
		!strings.Contains(summary, "no certificate will point at it: set TRSTCTL_CA_PUBLICATION_BASE_URL") {
		t.Fatalf("summary does not explain the listener:\n%s", summary)
	}
	cfg.CA.HierarchyRevocationBaseURL = "http://pki.example.test"
	if strings.Contains(configSummary(cfg), "no certificate will point at it") {
		t.Fatal("the summary warns although a base address is set")
	}
}

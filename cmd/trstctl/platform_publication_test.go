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

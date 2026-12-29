// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestCodeSigningTransparencyOffIsExplicitAndRefusedWhenRegulated(t *testing.T) {
	signing := CodeSigning{Enabled: true, Keys: []CodeSigningKey{{TenantID: "tenant", ID: "release", CreateIfMissing: true}}}
	errorText := func(c CodeSigning) string {
		var all []string
		for _, err := range validateCodeSigning(c) {
			all = append(all, err.Error())
		}
		return strings.Join(all, "\n")
	}
	// A log stays required unless it is turned off by name.
	if got := errorText(signing); !strings.Contains(got, "log_public_key_file") || !strings.Contains(got, "transparency to off") {
		t.Fatalf("default without a log: %q", got)
	}
	signing.Transparency = "off"
	if got := errorText(signing); got != "" {
		t.Fatalf("off: %q", got)
	}
	signing.Rekor.Endpoint = "https://rekor.example.com/api/v1/log/entries"
	if got := errorText(signing); !strings.Contains(got, "remove code_signing.rekor") {
		t.Fatalf("off with a log: %q", got)
	}
	signing.Transparency, signing.Rekor = "none", CodeSigningRekor{}
	if got := errorText(signing); !strings.Contains(got, "must be required or off") {
		t.Fatalf("unknown value: %q", got)
	}

	cfg := Default()
	cfg.CodeSigning = signing
	cfg.CodeSigning.Transparency = "off"
	const refusal = "code_signing.transparency cannot be off under ca.governance_mode=regulated"
	if err := cfg.Validate(); err != nil && strings.Contains(err.Error(), refusal) {
		t.Fatalf("refused without regulated governance: %v", err)
	}
	cfg.CA.GovernanceMode = GovernanceRegulated
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("regulated governance: %v", err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package aimodel

import "testing"

// A path or an address says where something is, and a person needs it whole. A key in the same
// place is still taken out.
func TestRedactorsKeepPathsAndStripKeys(t *testing.T) {
	const key = "wJalrXUtnFEMIbPxRfiCY9ZmK7MDENGq2" // #nosec G101 -- fabricated shape, no value is real (CWE-798)
	const digest = "9f2c51a0b7d4e8f36c1a2b9d0e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5"
	for name, c := range map[string]struct {
		in, model, shown string
	}{
		"install path": {in: "/Users/Shankar2/Desktop/Work/TrialRun21/certs/LegacyCRM.pem"},
		"unix path":    {in: "installed at /etc/pki/tls/private/WebFrontendProduction2027/fullchain.pem"},
		"address":      {in: "https://hooks.example.com/services/Alerts/Platform2027/notify"},
		"ssh digest":   {in: "SHA256 " + digest, model: "SHA256 [REDACTED]"},
		"token in path": {in: "https://hooks.example.com/services/T0001/" + key,
			model: "https://hooks.example.com/services/T0001/[REDACTED]", shown: "https://hooks.example.com/services/T0001/[REDACTED]"},
		"key alone": {in: "use " + key + " now", model: "use [REDACTED] now", shown: "use [REDACTED] now"},
		"base64 key with slashes": {in: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", // #nosec G101 -- AWS's documented example (CWE-798)
			model: "[REDACTED]", shown: "[REDACTED]"},
	} {
		model, shown := c.model, c.shown
		if model == "" {
			model = c.in
		}
		if shown == "" {
			shown = c.in
		}
		if got := DefaultRedactor(c.in); got != model {
			t.Errorf("%s: for a model %q, want %q", name, got, model)
		}
		if got := ShownRedactor(c.in); got != shown {
			t.Errorf("%s: shown %q, want %q", name, got, shown)
		}
		if ResidualSecret(DefaultRedactor(c.in)) {
			t.Errorf("%s: the gate refuses what the redactor passed", name)
		}
	}
}

// A long hexadecimal value that nothing calls a digest may be a key, so it is cut short.
func TestShortenBareHex(t *testing.T) {
	const hex = "9f3c51a0b7d4e8f36c1a2b9d0e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5" // #nosec G101 -- fabricated shape, no value is real (CWE-798)
	for in, want := range map[string]string{
		"use " + hex + " now":      "use 9f3c… (64 characters, not shown) now",
		"sha256:" + hex:            "sha256:" + hex,
		"SHA-256 " + hex:           "SHA-256 " + hex,
		"commit 0123456789abcdef":  "commit 0123456789abcdef",
		"https://h.example/" + hex: "https://h.example/9f3c… (64 characters, not shown)",
	} {
		if got := ShortenBareHex(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

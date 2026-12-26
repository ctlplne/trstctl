// SPDX-License-Identifier: BUSL-1.1

package evaluation_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The example must stay a file that trstctl's own settings check accepts with
// every switch turned on, and it must not switch anything on by itself.
func TestEnterpriseEvaluationExampleIsAccepted(t *testing.T) {
	raw, err := os.ReadFile("enterprise.env")
	if err != nil {
		t.Fatal(err)
	}
	setting := regexp.MustCompile(`^# (TRSTCTL_[A-Z0-9_]+)=(.*)$`)
	env := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "#") {
			t.Fatalf("a line is active as shipped: %q", line)
		}
		if match := setting.FindStringSubmatch(line); match != nil {
			env[match[1]] = strings.ReplaceAll(match[2], "00000000-0000-0000-0000-000000000000", "3b7f0c52-5a5e-4a0e-9d5c-6f5b0e6f8a11")
		}
	}
	example, err := os.ReadFile("enterprise.json")
	if err != nil {
		t.Fatal(err)
	}
	filled := t.TempDir() + "/enterprise.json"
	content := strings.ReplaceAll(string(example), "00000000-0000-0000-0000-000000000000", "3b7f0c52-5a5e-4a0e-9d5c-6f5b0e6f8a11")
	if err := os.WriteFile(filled, []byte(content), 0o600); err != nil { // #nosec G703 -- a file in the test's own temporary folder (CWE-22)
		t.Fatal(err)
	}
	env["TRSTCTL_CONFIG_FILE"] = filled

	cfg, err := config.Load(func(name string) string { return env[name] })
	if err != nil {
		t.Fatalf("settings check refuses the example: %v", err)
	}
	if !cfg.PAM.Enabled || !cfg.CodeSigning.Enabled || len(cfg.CodeSigning.Keys) != 1 || !cfg.CodeSigning.TransparencyOff() ||
		!cfg.AttestedIssuance.Enabled || cfg.AttestedIssuance.TrustDomain == "" || !cfg.Secrets.EnableAPI ||
		len(cfg.Protocols.SSHUserPrincipals) != 2 {
		t.Fatal("the example does not switch on what it lists")
	}

	// The trust domain was the line the server alone complained about.
	delete(env, "TRSTCTL_ATTESTED_ISSUANCE_TRUST_DOMAIN")
	if _, err := config.Load(func(name string) string { return env[name] }); err == nil || !strings.Contains(err.Error(), "attested_issuance.trust_domain") {
		t.Fatalf("missing trust domain: %v", err)
	}
}

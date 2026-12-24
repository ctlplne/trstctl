// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// --check-config shows the approval policy, the secrets settings and the machine logins that are
// on, and says nothing about those that are off.
func TestCheckConfigShowsPolicySecretsAndMachineAuth(t *testing.T) {
	if got := policySecretsAndMachineAuthSummary(&config.Config{}); got != "" {
		t.Fatalf("a configuration with none of them printed %q", got)
	}
	cfg := &config.Config{}
	cfg.CA.Policy = config.PolicyGate{Enabled: true, Module: "package x", RequireApproval: true, RequiredApprovals: 1}
	cfg.Secrets.GitleaksBin = "/opt/gitleaks"
	cfg.Secrets.ScanRoots = []string{"/srv/scan"}
	cfg.Secrets.MachineAuth = []config.MachineAuthMethod{{Name: "jwt", TenantID: "t1", Scopes: []string{"secrets:read"}, JWKSJSON: `{"keys":[{"d":"private"}]}`}}
	got := policySecretsAndMachineAuthSummary(cfg)
	for _, want := range []string{"ca.policy.enabled: true", "ca.policy.require_approval: true", "ca.policy.required_approvals: 1",
		"secrets.gitleaks_bin: /opt/gitleaks", "secrets.scan_roots: /srv/scan", "machine_auth: 1 method(s)", "machine_auth.jwt: tenant t1, scopes: secrets:read"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "private") || strings.Contains(got, "package x") {
		t.Errorf("summary carries key or policy content:\n%s", got)
	}
}

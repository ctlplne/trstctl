// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/tenantnames"
)

func TestEvaluationConfigSummaryShowsRequestedServicesWithoutPrivateSettings(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg := config.Default()
		cfg.AI.EnableAPI = enabled
		cfg.AI.MCPWriteTools = enabled
		cfg.PAM.Enabled = enabled
		cfg.PAM.AllowEmptyTargets = enabled
		cfg.PAM.RequiredApprovals = 2
		cfg.Notifications.Email.Enabled = enabled
		cfg.Notifications.Email.NamedRecipients = enabled
		cfg.Notifications.Email.CertificateOwnerNotices = enabled
		cfg.Notifications.Email.Username = "private-user"
		cfg.Notifications.Email.To = []string{"private-recipient@example.test"}
		cfg.Notifications.Email.PasswordFile = "/private/mail-password"
		got := "\n" + configSummary(cfg)
		for _, name := range []string{
			"ai.enable_api", "ai.mcp_write_tools", "pam.enabled", "pam.allow_empty_targets",
			"notifications.email.enabled", "notifications.email.named_recipients",
			"notifications.email.certificate_owner_notices",
		} {
			if strings.Count(got, fmt.Sprintf("\n%s: %t\n", name, enabled)) != 1 {
				t.Errorf("missing or repeated %s setting with enabled=%t", name, enabled)
			}
		}
		if !strings.Contains(got, "\npam.required_approvals: 2\n") {
			t.Error("missing privileged access decision count")
		}
		for _, value := range []string{"private-user", "private-recipient", "mail-password"} {
			if strings.Contains(got, value) {
				t.Error("configuration summary exposed a mail setting")
			}
		}
	}
}

// A mistake in the names assigned to an organization otherwise shows only when
// a certificate is refused, so --check-config lists them.
func TestConfigSummaryListsTheDNSNamesOfEachOrganization(t *testing.T) {
	cfg := config.Default()
	if got := configSummary(cfg); !strings.Contains(got, "ca.tenant_dns_namespaces: none assigned") {
		t.Fatalf("summary without assignments:\n%s", got)
	}
	cfg.CA.TenantDNSNamespaces = tenantnames.Grants{
		"22222222-2222-2222-2222-222222222222": {"payments.example.test", "pay.example.test"},
		"11111111-1111-1111-1111-111111111111": {"apps.example.test"},
	}
	got := configSummary(cfg)
	first := strings.Index(got, "  11111111-1111-1111-1111-111111111111: apps.example.test\n")
	second := strings.Index(got, "  22222222-2222-2222-2222-222222222222: payments.example.test, pay.example.test\n")
	if first < 0 || second < first {
		t.Fatalf("summary does not list each organization's names in order:\n%s", got)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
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

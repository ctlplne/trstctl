// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"reflect"
	"testing"
)

// N0256: the email channel's named-recipient domain list is an operator setting.
func TestN0256NamedRecipientDomainsEnv(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED":                 "true",
		"TRSTCTL_NOTIFICATIONS_EMAIL_SMTP_ADDR":               "smtp.example:587",
		"TRSTCTL_NOTIFICATIONS_EMAIL_FROM":                    "alerts@example.test",
		"TRSTCTL_NOTIFICATIONS_EMAIL_TO":                      "oncall@example.test",
		"TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENTS":        "true",
		"TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENT_DOMAINS": "corp.example,ops.example",
	}
	cfg, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Notifications.Email.NamedRecipientDomains; !reflect.DeepEqual(got, []string{"corp.example", "ops.example"}) {
		t.Fatalf("named_recipient_domains = %v", got)
	}
}

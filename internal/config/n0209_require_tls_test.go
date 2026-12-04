// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

// N0209: the email channel's TLS requirement is an operator setting.
func TestN0209EmailRequireTLSEnv(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED":     "true",
		"TRSTCTL_NOTIFICATIONS_EMAIL_SMTP_ADDR":   "smtp.example:587",
		"TRSTCTL_NOTIFICATIONS_EMAIL_FROM":        "alerts@example.test",
		"TRSTCTL_NOTIFICATIONS_EMAIL_TO":          "oncall@example.test",
		"TRSTCTL_NOTIFICATIONS_EMAIL_REQUIRE_TLS": "true",
	}
	cfg, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Notifications.Email.RequireTLS {
		t.Fatal("TRSTCTL_NOTIFICATIONS_EMAIL_REQUIRE_TLS did not set require_tls")
	}
}

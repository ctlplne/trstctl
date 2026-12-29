// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// A value that looks right and is wrong has to be readable, and a secret never is.
func TestChangedSettingsShowValuesInEffectAndHideSecrets(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED":     "true",
		"TRSTCTL_NOTIFICATIONS_EMAIL_SMTP_ADDR":   "mail.example.test:2525",
		"TRSTCTL_NOTIFICATIONS_EMAIL_FROM":        "pki@example.test",
		"TRSTCTL_NOTIFICATIONS_EMAIL_TO":          "owners@example.test",
		"TRSTCTL_NOTIFICATIONS_EMAIL_USERNAME":    "pki",
		"TRSTCTL_NOTIFICATIONS_EMAIL_PASSWORD":    "hunter2-not-real",
		"TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW":       "45s",
		"TRSTCTL_NOTIFICATIONS_SLACK_WEBHOOK_URL": "https://hooks.example.test/T000/B000/xyz",
	}
	cfg, err := Load(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, s := range ChangedSettings(cfg) {
		lines = append(lines, s.Name+": "+s.Value)
	}
	said := strings.Join(lines, "\n")
	for _, want := range []string{"notifications.email.smtp_addr: mail.example.test:2525", "lifecycle.not_before_skew: 45s", "notifications.email.password: set"} {
		if !strings.Contains(said, want) {
			t.Errorf("missing %q in:\n%s", want, said)
		}
	}
	for _, never := range []string{"hunter2", "B000"} {
		if strings.Contains(said, never) {
			t.Errorf("a secret is printed:\n%s", said)
		}
	}
	for _, s := range ChangedSettings(Default()) {
		t.Errorf("an unchanged setting is listed: %+v", s)
	}
}

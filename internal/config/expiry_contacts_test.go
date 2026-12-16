// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

func TestExpiryOwnerNoticesRequireExplicitPermission(t *testing.T) {
	cfg := Notifications{Email: NotificationEmail{SMTPAddr: "localhost:25", From: "alerts@drill.example", To: []string{"team@drill.example"}}}
	if cfg.Email.CertificateOwnerNotices {
		t.Fatal("personal expiry delivery must default off")
	}
	setNotificationEnv(func(key string) string {
		if key == "TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_OWNER_NOTICES" {
			return "true"
		}
		return ""
	}, &cfg)
	if !cfg.Email.CertificateOwnerNotices {
		t.Fatal("missing opt-in")
	}
	for _, on := range []bool{true, false} {
		for _, named := range []bool{true, false} {
			cfg.Email.Enabled = on
			cfg.Email.NamedRecipients = named
			if got := len(validateNotifications(cfg)) == 0; got != (on && named) {
				t.Fatalf("enabled=%t named=%t validated=%t", on, named, got)
			}
		}
	}
}

func TestExpiryResponseWindow(t *testing.T) {
	for _, v := range []struct {
		input string
		valid bool
	}{{"", true}, {"1m", true}, {"24h", true}, {"168h", true}, {"59s", false}, {"-30m", false}, {"0", false}, {"169h", false}, {"ten", false}} {
		var cfg Notifications
		setNotificationEnv(func(key string) string {
			if key == "TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_RESPONSE_WINDOW" {
				return v.input
			}
			return ""
		}, &cfg)
		if cfg.Email.CertificateResponseWindow != v.input || (len(validateNotifications(cfg)) == 0) != v.valid {
			t.Fatalf("unexpected response interval validation for %q", v.input)
		}
	}
}

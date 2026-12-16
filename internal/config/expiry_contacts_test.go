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

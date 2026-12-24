// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestRevocationNoticesNameTheSettingAndNeverInventAnAddress(t *testing.T) {
	var c Config
	c.CA.PublicationHTTPAddr = ":8080"
	notices := c.RevocationNotices()
	if len(notices) != 2 || !strings.Contains(notices[0], "ca.publication_base_url") || !strings.Contains(notices[0], ":8080") ||
		!strings.Contains(notices[1], "ca.hierarchy_revocation_base_url") {
		t.Fatalf("notices = %q; want one for each CA kind naming its setting, and the listener", notices)
	}
	for _, n := range notices {
		if strings.Contains(n, "http://") || strings.Contains(n, "https://") {
			t.Fatalf("notice %q suggests an address", n)
		}
	}
	c.CA.PublicationBaseURL = "https://pki.example.test"
	c.CA.HierarchyRevocationBaseURL = "https://pki.example.test"
	if got := c.RevocationNotices(); len(got) != 0 {
		t.Fatalf("notices with both set = %q; want none", got)
	}
}

func TestAlertNoticesAppearOnlyWhenNoChannelIsSet(t *testing.T) {
	var c Config
	c.Lifecycle.AlertBefore = "336h"
	got := c.AlertNotices()
	if len(got) != 1 || !strings.Contains(got[0], "336h") || !strings.Contains(got[0], "Notifications") || !strings.Contains(got[0], "laboratory") {
		t.Fatalf("notices = %q; want one that names the lead time, the place to repair it and a laboratory recipe", got)
	}
	c.Notifications.Email.Enabled = true
	if got := c.AlertNotices(); len(got) != 0 {
		t.Fatalf("notices with email on = %q; want none", got)
	}
}

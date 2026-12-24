// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"strings"
	"testing"
)

// A blocked destination says which settings let its channel through, in both the private range
// and the plain HTTP the receiver may use; a channel with no such settings says nothing more.
func TestBlockedDestinationNamesTheSettingsThatAllowIt(t *testing.T) {
	message := destinationBlockedError{hint: blockedDestinationHint("Slack")}.Error()
	for _, want := range []string{
		"outbound policy blocked a notification destination",
		"TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_PRIVATE_CIDRS",
		"TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_INSECURE_HTTP",
		"restart the control plane",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("message %q lacks %q", message, want)
		}
	}
	if got := (destinationBlockedError{hint: blockedDestinationHint("email")}).Error(); strings.Contains(got, "ALLOW_") {
		t.Errorf("a channel without these settings is told to set one: %q", got)
	}
	if strings.Contains(message, "127.") || strings.Contains(message, "://") {
		t.Errorf("message leaks an address: %q", message)
	}
}

// The message that ends a scan renders its findings one to a line under the summary.
func TestUrgentRiskMessageKeepsItsLines(t *testing.T) {
	text := FormatMessage(Alert{Kind: KindUrgentRisk, Subject: `Scan "estate" found 2 urgent risks`, OwnerName: "Payments", Detail: "1. a:443: Expired.\n2. b:443: Weak."})
	if !strings.HasPrefix(text, "Urgent risks: Scan") || !strings.Contains(text, "owner Payments\n1. a:443") || !strings.HasSuffix(text, "2. b:443: Weak.") {
		t.Fatalf("message = %q", text)
	}
	if one := FormatMessage(Alert{Kind: KindUrgentRisk, Subject: "CI admin token", Detail: "one line"}); strings.Contains(one, "Urgent risks:") {
		t.Fatalf("a single-line alert changed its format: %q", one)
	}
}

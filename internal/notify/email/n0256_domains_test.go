// SPDX-License-Identifier: BUSL-1.1

package email_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/email"
)

// N0256: with a recipient-domain list, a named notice goes only to an address
// in one of those domains; an address a tenant wrote anywhere else is refused
// and nothing is sent.
func TestN0256NamedRecipientDomainsLimitWhoIsMailed(t *testing.T) {
	named := func(address string) notify.Alert {
		return notify.Alert{Kind: notify.KindEmergencyAccess, TenantID: "t1", Subject: "postgres/orders",
			Recipient: &notify.AlertRecipient{Kind: "approver", Subject: "dana", Email: address}}
	}
	fake := &fakeSender{}
	ch := email.New("smtp.example:587", "alerts@trstctl.example", []string{"oncall@example.com"},
		email.WithSender(fake), email.WithNamedRecipients(), email.WithNamedRecipientDomains([]string{" @Corp.Example ", ""}))
	if err := ch.Notify(context.Background(), named("dana@CORP.example")); err != nil {
		t.Fatalf("an address in the list was refused: %v", err)
	}
	for _, outside := range []string{"eve@evil.example", "eve@sub.corp.example", "eve@corp.example.evil.test"} {
		if err := ch.Notify(context.Background(), named(outside)); err == nil {
			t.Fatalf("%s is outside the list and was mailed", outside)
		}
	}
	if fake.Calls() != 1 {
		t.Fatalf("sent %d messages, want only the allowed one", fake.Calls())
	}
	// The list does not touch the ordinary recipient list.
	if err := ch.Notify(context.Background(), notify.Alert{Kind: notify.KindEmergencyAccess, TenantID: "t1", Subject: "x"}); err != nil {
		t.Fatal(err)
	}
}

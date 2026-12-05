// SPDX-License-Identifier: BUSL-1.1

package email_test

import (
	"context"
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/email"
)

// N0256: named notices are limited per tenant per hour. A notice past the limit
// is refused and nothing is sent; a retry of a delivery already counted goes
// through; another tenant and the ordinary recipient list are not affected.
func TestN0256NamedNoticesAreRateLimitedPerTenant(t *testing.T) {
	fake := &fakeSender{}
	ch := email.New("smtp.example:587", "alerts@trstctl.example", []string{"oncall@example.com"},
		email.WithSender(fake), email.WithNamedRecipients(), email.WithNamedRecipientRate(3))
	send := func(tenant, id string, named bool) error {
		alert := notify.Alert{Kind: notify.KindEmergencyAccess, TenantID: tenant, Subject: "postgres/orders"}
		if named {
			alert.Recipient = &notify.AlertRecipient{Kind: "approver", Subject: "dana", Email: "dana@corp.example"}
		}
		return ch.NotifyDelivery(context.Background(), alert, notify.NotificationDeliveryReceipt{ID: id, PayloadDigest: "d-" + id})
	}
	for i := 0; i < 3; i++ {
		if err := send("t1", fmt.Sprintf("n-%d", i), true); err != nil {
			t.Fatalf("named notice %d inside the limit: %v", i, err)
		}
	}
	if err := send("t1", "n-3", true); err == nil {
		t.Fatal("a named notice past the tenant's limit was sent")
	}
	if fake.Calls() != 3 {
		t.Fatalf("sent %d messages, want 3", fake.Calls())
	}
	if err := send("t1", "n-1", true); err != nil {
		t.Fatalf("a retry of a counted delivery was refused: %v", err)
	}
	if err := send("t2", "n-0", true); err != nil {
		t.Fatalf("another tenant was limited by the first: %v", err)
	}
	if err := send("t1", "plain", false); err != nil {
		t.Fatalf("the ordinary recipient list was limited: %v", err)
	}
}

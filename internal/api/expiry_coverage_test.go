// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

func TestExpiryInterimLegacyInbox(t *testing.T) {
	alert := notify.Alert{Kind: notify.KindCertificateExpiry, CertificateID: "leaf", Subject: "api.example.test", EscalationRecipients: []notify.AlertRecipient{{Subject: "approver", DisplayName: "Private", Email: "private@example.test", Roles: []string{"admin"}}}}
	b, err := json.Marshal(alert)
	if err != nil {
		t.Fatal(err)
	}
	got := toNotificationResponse(store.NotificationOutboxRecord{Destination: notify.DestinationExpiry, Payload: b})
	encoded, err := json.Marshal(got)
	if err != nil || got.CertificateID != "leaf" || len(got.EscalationRecipients) > 0 || strings.Contains(string(encoded), "private@example.test") {
		t.Fatal("unassigned certificate exposed unrelated contacts in inbox")
	}
	// An upgrade does not rewrite who a delivered notice went to.
	sent := toNotificationResponse(store.NotificationOutboxRecord{Destination: notify.DestinationExpiry, Payload: b, Status: "delivered"})
	if len(sent.EscalationRecipients) != 1 {
		t.Fatalf("a delivered notice lost its recipients: %+v", sent.EscalationRecipients)
	}
}

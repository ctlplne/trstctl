// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPNotificationReadKeepsDeliveryAndHumanResponseSeparate(t *testing.T) {
	const raw = `{"id":"9007199254740993","tenant_id":"private-tenant","kind":"certificate.expiry",
 "status":"dead","severity":"critical","attempts":10,"created_at":"2026-12-19T00:00:00Z",
 "owner_id":"40000000-0000-4000-8000-000000000001","owner_email":"private-recipient@example.test","owner_name":"private-owner",
 "read_at":"2026-12-19T00:01:00Z","has_retry_history":true,"idempotency_key":"private-key","last_error":"private-host",
 "response":{"state":"waiting","responder":"private-recipient","actor":"private-actor","due_at":"2026-12-20T00:00:00Z","assigned_to_you":true},
 "detail":"private-message","subject":"private-subject","deliveries":[{"id":"private-id","source":"private-channel"}]}`
	detail, err := mcpInventoryResult("rest_get_notification", []byte(raw))
	if err != nil || len(detail.Findings) != 1 {
		t.Fatalf("missing notification detail: %v", err)
	}
	b, _ := json.Marshal(detail)
	if strings.Contains(string(b), "private-") {
		t.Fatal("notification disclosed restricted data")
	}
	f := detail.Findings[0]
	a := f.Attributes
	if f.FindingID != "notification:9007199254740993" || a["notification_id"] != "9007199254740993" || a["delivery_status"] != "dead" || a["attempts"] != "10" || a["read_at"] == "" || a["delivered_at"] != "" || a["response_state"] != "waiting" || a["response_due_at"] == "" || a["assigned_to_you"] != "true" || a["accepted_at"] != "" || a["owner_id"] != "40000000-0000-4000-8000-000000000001" || a["has_retry_history"] != "true" {
		t.Fatal("masked ID, delivery status, owner or personal response was lost or misreported")
	}
	list, err := mcpInventoryResult("rest_list_notifications", []byte(`{"items":[`+raw+`],"next_cursor":"continue","next_reply":{"actor":"private-actor"}}`))
	if err != nil || list.NextCursor != "continue" || !list.Truncated || list.Sufficient == nil || *list.Sufficient || len(list.Findings) != 1 || list.Findings[0].FindingID != f.FindingID {
		t.Fatalf("incorrect notification page: %v", err)
	}
	b, _ = json.Marshal(list)
	if strings.Contains(string(b), "private-") {
		t.Fatal("notification list disclosed restricted data")
	}
}

func TestMCPNotificationReadRejectsUnusableRecords(t *testing.T) {
	const good = `{"id":"42","status":"sent","kind":"certificate.expiry","created_at":"2026-12-19T00:00:00Z","attempts":1}`
	for _, msg := range []string{"null", "{}", strings.Replace(good, "42", "private-value", 1), strings.Replace(good, "42", "0", 1), strings.Replace(good, "42", "0042", 1), strings.Replace(good, "sent", "invented", 1), strings.Replace(good, "\"attempts\":1", "\"attempts\":-1", 1), strings.Replace(good, ",\"attempts\":1", "", 1)} {
		if _, err := mcpInventoryResult("rest_get_notification", []byte(msg)); err == nil {
			t.Error("malformed notification became evidence")
		}
	}
}

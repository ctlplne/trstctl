// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

func TestM0067ACMEDNS01RecordEventHidesGlobalOutboxID(t *testing.T) {
	m := orchestrator.Message{ID: 4242, TenantID: "tenant-a", IdempotencyKey: "acme.dns01.present:cfg:rec:v"}
	ev := newACMEDNS01RecordEvent(m, acmeDNS01OutboxPayload{ConfigID: "cfg", Provider: "p", Domain: "d", RecordName: "rec"})
	if ev.OutboxID == m.ID || ev.OutboxID <= 0 || ev.OutboxID != orchestrator.OpaqueOutboxHandle("tenant-a", m.IdempotencyKey) {
		t.Fatalf("event outbox_id = %d, want the opaque handle and not the row id %d", ev.OutboxID, m.ID)
	}
}

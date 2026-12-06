// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// Outbox row IDs come from one counter every tenant shares. A tenant that saw
// two of them could subtract and learn how much outbound work all the other
// tenants queued in between. The API shows each tenant its own scrambling of
// the ID instead (C0543, M0067).
func TestM0067OutboxRowIDsAreMaskedPerTenant(t *testing.T) {
	const tenantA, tenantB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	raw := int64(4242)
	shown := map[string]int64{}

	n := toNotificationResponse(store.NotificationOutboxRecord{ID: raw, TenantID: tenantA})
	id, err := strconv.ParseInt(n.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	shown["notification id"] = id
	shown["itsm ticket"] = toITSMTicketResponse(orchestrator.ITSMTicketQueued{TenantID: tenantA, OutboxID: raw}).OutboxID
	shown["connector delivery"] = *toConnectorDeliveryResponse(store.ConnectorDeliveryReceipt{TenantID: tenantA, OutboxID: &raw}).OutboxID
	shown["rotation run"] = *toRotationRunResponse(store.RotationRun{TenantID: tenantA, OutboxID: &raw}).OutboxID
	shown["recovery check"] = *toEndpointRecoveryCheckResponse(store.EndpointRecoveryCheck{TenantID: tenantA, JobID: &raw}).JobID
	integration := toResponseIntegrationDispatchResponse(orchestrator.ResponseIntegrationQueued{TenantID: tenantA,
		Destinations: []orchestrator.ResponseIntegrationQueuedDestination{{OutboxID: raw}}})
	shown["response integration"] = integration.Destinations[0].OutboxID
	shown["cancelled job"] = maskOutboxIDs(tenantA, []int64{raw})[0]

	for name, got := range shown {
		if got == raw || got <= 0 {
			t.Errorf("%s shows %d for outbox row %d", name, got, raw)
		}
		if got > 1<<53 {
			t.Errorf("%s = %d is not exact as a JSON number in a browser", name, got)
		}
		back, ok := tenantview.UnmaskID(tenantA, tenantview.OutboxID, got)
		if !ok || back != raw {
			t.Errorf("%s: %d does not lead back to the row (%d, %v)", name, got, back, ok)
		}
	}
	// The next row does not show as the next number, and another tenant sees a
	// different number for the same row.
	next := toITSMTicketResponse(orchestrator.ITSMTicketQueued{TenantID: tenantA, OutboxID: raw + 1}).OutboxID
	if d := next - shown["itsm ticket"]; d == 1 || d == -1 {
		t.Fatal("neighboring rows show as neighboring numbers")
	}
	if other := toITSMTicketResponse(orchestrator.ITSMTicketQueued{TenantID: tenantB, OutboxID: raw}).OutboxID; other == shown["itsm ticket"] {
		t.Fatal("two tenants see the same number for one row")
	}
	// No ID stays no ID.
	if toConnectorDeliveryResponse(store.ConnectorDeliveryReceipt{TenantID: tenantA}).OutboxID != nil {
		t.Fatal("a delivery without an outbox row gained one")
	}

	// The ID a tenant was shown finds the row; the raw row ID and another
	// tenant's ID do not find it.
	path := func(tenant string, value int64) (int64, error) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.SetPathValue("id", strconv.FormatInt(value, 10))
		return notificationPathID(r, tenant)
	}
	if got, err := path(tenantA, shown["notification id"]); err != nil || got != raw {
		t.Fatalf("shown notification id resolves to %d, %v", got, err)
	}
	if got, err := path(tenantB, shown["notification id"]); err == nil && got == raw {
		t.Fatal("another tenant's shown id resolved to the same row")
	}
	if got, err := path(tenantA, raw); err == nil && got == raw {
		t.Fatal("the raw row id is still accepted")
	}
}

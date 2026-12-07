// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantview"
)

// The "/v2" evidence ID scheme is tied to the outbox reference schema version:
// the ID of a reference-version event derives from the keyed reference, the ID
// of an earlier event from the raw row, and an agent report that arrives again
// after an upgrade keeps the ID the retained event carries.
func TestC0543RetainedEvidenceIDKeepsAnOlderEventAndFailsOnLookupError(t *testing.T) {
	const tenant, kind, key, row = "11111111-1111-4111-8111-111111110543", "connector-delivery-agent-event", "k:attempt:1", int64(77)
	ctx := t.Context()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	a := &agentService{log: log}

	newID, legacy := evidenceID(kind, tenant, key, row), legacyEvidenceID(kind, tenant, key, row)
	if newID == legacy {
		t.Fatal("the reference-version ID equals the raw-row ID")
	}
	if tenantview.IsRef(row) || !tenantview.IsRef(tenantview.EncodeRef(tenant, tenantview.OutboxID, row)) ||
		projections.ConnectorDeliveryRefSchemaVersion <= projections.ConnectorReceiverCompletionSchemaVersion {
		t.Fatal("the /v2 scheme is no longer paired with the reference schema version")
	}
	if got, err := a.retainedEvidenceID(ctx, kind, tenant, key, row); err != nil || got != newID {
		t.Fatalf("nothing retained: %q, %v; want the new ID", got, err)
	}

	// An older replica retained this report under the row-ID derivation.
	old := events.Event{ID: legacy, TenantID: tenant, Type: projections.EventConnectorDeliveryRecorded,
		SchemaVersion: projections.ConnectorReceiverCompletionSchemaVersion,
		Data:          []byte(`{"id":"r","outbox_id":77,"destination":"connector.deploy","status":"delivered","idempotency_key":"k"}`)}
	if _, err := log.Append(ctx, old); err != nil {
		t.Fatalf("seed the retained old-shape event: %v", err)
	}
	if got, err := a.retainedEvidenceID(ctx, kind, tenant, key, row); err != nil || got != legacy {
		t.Fatalf("retained old event: %q, %v; want its legacy ID", got, err)
	}
	// A zero row has nothing to look up.
	if got, err := a.retainedEvidenceID(ctx, kind, tenant, key, 0); err != nil || got != legacyEvidenceID(kind, tenant, key, 0) {
		t.Fatalf("zero row: %q, %v", got, err)
	}

	// A lookup that fails must fail the write: falling back to the new ID
	// would append a second event for a report that is already retained.
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := a.retainedEvidenceID(ctx, kind, tenant, key, row)
	if err == nil || got != "" || !strings.Contains(err.Error(), "look up retained evidence") {
		t.Fatalf("lookup error was swallowed: %q, %v", got, err)
	}
}

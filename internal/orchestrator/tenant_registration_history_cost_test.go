// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
)

// A new customer's first registration must not read what other customers did.
func TestInitialTenantHistoryReadsOnlyThatTenantsLifecycle(t *testing.T) {
	ctx := t.Context()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const tenant, other = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	for range 50 {
		if _, err := log.Append(ctx, events.Event{TenantID: other, Type: "test.other", Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := log.Append(ctx, events.Event{TenantID: other, Type: projections.EventTenantRegistered, Data: []byte(`{"name":"other"}`)}); err != nil {
		t.Fatal(err)
	}
	before := log.SourceEnvelopesRead()
	if err := requireInitialTenantHistory(ctx, log, tenant, "pending"); err != nil {
		t.Fatal(err)
	}
	// The typed read looks at the one event of these types that another
	// tenant has in the shared lane, and at none of its other history.
	if read := log.SourceEnvelopesRead() - before; read > 1 {
		t.Fatalf("first registration read %d events of other tenants", read)
	}
	if _, err := log.Append(ctx, events.Event{TenantID: tenant, Type: projections.EventTenantOffboarded, Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := requireInitialTenantHistory(ctx, log, tenant, "pending"); err == nil {
		t.Fatal("an offboarded tenant was provisioned again as new")
	}
}

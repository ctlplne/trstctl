// SPDX-License-Identifier: BUSL-1.1

package retirement

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
)

// A retirement command without a tenant position freezes the history at a
// deployment position. Reading it must not read what other tenants appended.
func TestRetirementFrozenPrefixReadsOnlyThatTenant(t *testing.T) {
	ctx := t.Context()
	const tenant = "a1000000-0000-4000-8000-000000000001"
	const otherTenant = "b2000000-0000-4000-8000-000000000002"
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	appendEvent := func(tenantID string) events.Event {
		t.Helper()
		stored, err := log.Append(ctx, events.Event{TenantID: tenantID, Type: "audit.other", Data: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	appendEvent(tenant)
	for range 300 {
		appendEvent(otherTenant)
	}
	frozen := appendEvent(tenant)
	before := log.SourceEnvelopesRead()
	facts, later, err := (&Handler{log: log}).replayEvidence(ctx,
		RequestedV1{TenantID: tenant, KeyID: "key-a", LedgerPosition: frozen.Sequence})
	if err != nil || later || len(facts) != 2 || facts[1].Sequence != frozen.Sequence {
		t.Fatalf("frozen prefix = %d facts, later=%v, err=%v", len(facts), later, err)
	}
	if read := log.SourceEnvelopesRead() - before; read > 4 {
		t.Fatalf("a two-event prefix read %d events", read)
	}
}

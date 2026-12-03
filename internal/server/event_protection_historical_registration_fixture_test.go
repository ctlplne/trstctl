// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
)

func appendRetainedHistoricalRegistration(t *testing.T, cfg config.NATS, tenantID string) {
	t.Helper()
	fixture, err := eventstest.OpenFixture(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open retained registration fixture: %v", err)
	}
	defer func() { _ = fixture.Close() }()
	if _, err := fixture.Append(t.Context(), events.Event{
		Type: projections.EventTenantRegistered, TenantID: tenantID,
		Data: []byte(`{"name":"Historical name refresh"}`),
	}); err != nil {
		t.Fatalf("append retained registration fixture: %v", err)
	}
}

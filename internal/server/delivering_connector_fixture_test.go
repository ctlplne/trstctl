// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/connector"
)

// withDeliveringConnector gives a served harness a connector that takes what it
// is sent, for tests that need an identity to reach deployed.
func withDeliveringConnector(name string) func(*Deps) {
	return func(d *Deps) {
		d.ConnectorRegistry = connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
		d.ConnectorRegistry.RegisterWithReplaySafety(&connectorReplayProbe{name: name}, connector.ReplaySafetyReconciled)
	}
}

// reportServedDelivery stands for the host agent's receipt in a served fixture
// that has no agent enrolled.
func reportServedDelivery(t *testing.T, h *servedHarness, identityIDs ...string) {
	t.Helper()
	for _, id := range identityIDs {
		if err := followDelivery(t.Context(), h.srv.orch, h.store, nil, h.tenant, deliveryOutcome{identityID: id, delivered: true}); err != nil {
			t.Fatalf("report the delivery of %s: %v", id, err)
		}
	}
}

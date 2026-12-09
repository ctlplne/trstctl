// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// openRegisteredTenantLog supplies a real tenant lifecycle before server.Build
// projects it. An API token alone does not provision an active tenant. Keep
// openLog empty for projection tests that exercise their own event histories.
func openRegisteredTenantLog(t *testing.T, st *store.Store) (*events.Log, *seal.LocalKEK) {
	t.Helper()
	deployment := issuanceTestKEK(t)
	log, err := serving.Open(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, st, deployment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.Append(t.Context(), events.Event{
		Type: projections.EventTenantRegistered, TenantID: tenantA,
		Time: time.Now().UTC(), Data: tenantRegistered("Acme"),
	}); err != nil {
		t.Fatalf("append serving tenant registration: %v", err)
	}
	return log, deployment
}

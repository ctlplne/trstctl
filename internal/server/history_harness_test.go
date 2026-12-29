// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
)

// newHistoryHarness serves a control plane whose event log can rewrite its history, which an
// erasure needs. deps adds what a test turns on.
func newHistoryHarness(t *testing.T, deps Deps) *servedHarness {
	t.Helper()
	ctx := context.Background()
	const tenantID = "f7000000-0000-4000-8000-000000000001"
	st := newServerTestStore(t)
	auditKey, err := jose.GenerateRSASigningKey("history-harness")
	if err != nil {
		t.Fatal(err)
	}
	log, err := openHistoryAwareEventLog(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, st, auditKey,
		events.WithFixtureAppendAdmission())
	if err != nil {
		t.Fatal(err)
	}
	registerServerTestTenant(t, st, log, tenantID, "history")
	deps.Store, deps.Log, deps.AuditSigningKey = st, log, auditKey
	srv, err := Build(ctx, deps)
	if err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Shutdown(context.Background())
	})
	return &servedHarness{srv: srv, ts: ts, tenant: tenantID, log: log, store: st}
}

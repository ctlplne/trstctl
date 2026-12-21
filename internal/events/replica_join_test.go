// SPDX-License-Identifier: BUSL-1.1

package events_test

import (
	"context"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
)

// A replica joining a live deployment opens the settled event stream while a
// peer holds the history-rewrite operation lock: a live replica holds shared
// history locks almost continuously, and waiting for the exclusive lock made a
// joining replica stall for minutes (HA stand-in run).
func TestReplicaOpensSettledStreamWhileAPeerHoldsTheRewriteLock(t *testing.T) {
	srv, err := natsserver.NewServer(&natsserver.Options{
		ServerName: "replica-join", JetStream: true, StoreDir: t.TempDir(), Port: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("external server not ready")
	}
	t.Cleanup(srv.Shutdown)
	cfg := config.NATS{Mode: config.NATSExternal, URL: srv.ClientURL(), Replicas: 1, AllowSingleReplica: true}
	coordinator := &aud127HistoryCoordinator{}
	first, err := eventstest.OpenFixture(context.Background(), cfg, events.WithHistoryRewriteCoordinator(coordinator))
	if err != nil {
		t.Fatalf("first replica: %v", err)
	}
	t.Cleanup(func() { _ = first.Close() })
	if _, err := first.Append(context.Background(), events.Event{Type: "test.replica-join", TenantID: "tenant-a", Data: []byte("event")}); err != nil {
		t.Fatal(err)
	}

	coordinator.operation.Lock() // a peer's rewrite operation, or a lock it cannot get a gap in
	defer coordinator.operation.Unlock()
	opened := make(chan error, 1)
	go func() {
		second, err := eventstest.OpenFixture(context.Background(), cfg, events.WithHistoryRewriteCoordinator(coordinator))
		if err == nil {
			_ = second.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		if err != nil {
			t.Fatalf("joining replica: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a joining replica waited for the exclusive rewrite lock to open a settled stream")
	}
}

// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"errors"
	"strings"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"

	"trstctl.com/trstctl/internal/config"
)

// The log keeps every event for good, so an operator has to see its storage fill, and a
// full one has to say so.
func TestStorageUseGrowsAndAFullLogSaysSo(t *testing.T) {
	const limit = 256 << 10
	srv, err := natsserver.NewServer(&natsserver.Options{
		ServerName: "small-log", JetStream: true, StoreDir: t.TempDir(), JetStreamMaxStore: limit, Port: -1, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(srv.Shutdown)
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("NATS did not start")
	}
	log, err := Open(t.Context(), config.NATS{Mode: config.NATSExternal, URL: srv.ClientURL(), Replicas: 1, AllowSingleReplica: true, AllowPlaintextDev: true}, WithFixtureAppendAdmission())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	event := Event{Type: "test.recorded", TenantID: "11111111-1111-1111-1111-111111111111", Data: []byte(`{"note":"` + strings.Repeat("x", 4096) + `"}`)}
	if _, err := log.Append(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	first, err := log.StorageUse(t.Context())
	if err != nil || first.Bytes < 4096 || first.LimitBytes != 0 {
		t.Fatalf("storage use = %+v, %v; want more than the event and no limit that this account can see", first, err)
	}
	var full error
	for range 2 * limit / 4096 {
		if _, full = log.Append(t.Context(), event); full != nil {
			break
		}
	}
	if !errors.Is(full, ErrStorageFull) || !errors.Is(full, ErrPublish) {
		t.Fatalf("a full log refused an event with %v, want ErrStorageFull", full)
	}
	if last, err := log.StorageUse(t.Context()); err != nil || last.Bytes < limit/2 {
		t.Fatalf("storage use of a full log = %+v, %v", last, err)
	}
}

func TestStorageUseKnowsTheEmbeddedLimit(t *testing.T) {
	log, err := Open(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, WithFixtureAppendAdmission())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if use, err := log.StorageUse(t.Context()); err != nil || use.LimitBytes == 0 {
		t.Fatalf("storage use = %+v, %v; want the embedded server's limit", use, err)
	}
}

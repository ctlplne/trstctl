// SPDX-License-Identifier: BUSL-1.1

package kmip

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/server"
)

func TestKMIPHeldConnectionEndsAtAbsoluteLifetime(t *testing.T) {
	const serverName = "kmip.connection-age.test"
	material, err := mtls.GenerateSignerPeerMaterial(t.TempDir(), serverName, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	log, wrapper := kmipReplicaFixture(t)
	pools := bulkhead.NewSet(bulkhead.Config{Name: bulkhead.SubsystemKMIP, Workers: 1, Queue: 2})
	t.Cleanup(pools.Close)
	h := startKMIPWireRuntime(t, server.KMIPFactoryDeps{
		StartupContext: context.Background(),
		Protocols: config.Protocols{KMIP: config.KMIPProtocol{
			Enabled: true, TenantID: "kmip-connection-age", Addr: "127.0.0.1:0",
			CertFile: material.Signer.CertFile, KeyFile: material.Signer.KeyFile,
			ClientCAFile: material.Signer.PeerCAFile,
		}},
		ProtocolTenant: "kmip-connection-age",
		Bulkhead:       pools,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		EventLog:       log,
		KeyWrapper:     wrapper,
	}, material, serverName)
	// Set the test's connection cap before the listener accepts any client.
	h.runtime.(*Runtime).connectionLifetime.Store(int64(3 * time.Second))
	conn := h.dial(t)
	defer func() { _ = conn.Close() }()
	query := kmipRequestFrame(OperationQuery, ttlvStructure(TagRequestPayload,
		ttlvEnumeration(TagQueryFunction, queryFunctionOperations)))
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(conn, defaultWireFrameCap); err != nil {
		t.Fatalf("initial Query failed: %v", err)
	}
	time.Sleep(3200 * time.Millisecond)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write(query)
	if _, err := ReadFrame(conn, defaultWireFrameCap); err == nil {
		t.Fatal("KMIP kept serving after the connection's absolute lifetime")
	}
}

func TestKMIPHandshakeDeadlineReleasesConnectionWorker(t *testing.T) {
	const serverName = "kmip.handshake-deadline.test"
	material, err := mtls.GenerateSignerPeerMaterial(t.TempDir(), serverName, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	log, wrapper := kmipReplicaFixture(t)
	pools := bulkhead.NewSet(bulkhead.Config{Name: bulkhead.SubsystemKMIP, Workers: 1, Queue: 2})
	t.Cleanup(pools.Close)
	h := startKMIPWireRuntime(t, server.KMIPFactoryDeps{
		StartupContext: context.Background(),
		Protocols: config.Protocols{KMIP: config.KMIPProtocol{
			Enabled: true, TenantID: "kmip-handshake-deadline", Addr: "127.0.0.1:0",
			CertFile: material.Signer.CertFile, KeyFile: material.Signer.KeyFile,
			ClientCAFile: material.Signer.PeerCAFile,
		}},
		ProtocolTenant: "kmip-handshake-deadline",
		Bulkhead:       pools,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		EventLog:       log,
		KeyWrapper:     wrapper,
	}, material, serverName)
	runtime := h.runtime.(*Runtime)
	runtime.handshakeTimeout.Store(int64(2 * time.Second))
	raw, err := net.DialTimeout("unix", h.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	until := time.Now().Add(time.Second)
	for runtime.handshakePool.Stats().Submitted == 0 && time.Now().Before(until) {
		time.Sleep(5 * time.Millisecond)
	}
	if runtime.handshakePool.Stats().Submitted == 0 {
		t.Fatal("KMIP handshake did not enter its bounded pre-auth pool")
	}
	if got := runtime.pool.Stats().Submitted; got != 0 {
		t.Fatalf("connection pool received an incomplete handshake: %d", got)
	}
	conn := h.dial(t)
	defer func() { _ = conn.Close() }()
	query := kmipRequestFrame(OperationQuery, ttlvStructure(TagRequestPayload,
		ttlvEnumeration(TagQueryFunction, queryFunctionOperations)))
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(conn, defaultWireFrameCap); err != nil {
		t.Fatalf("subsequent KMIP query: %v", err)
	}
	if err := raw.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if n, err := raw.Read(one[:]); n != 0 || err != io.EOF {
		t.Fatalf("incomplete handshake stayed open: n=%d err=%v", n, err)
	}
}

func TestKMIPTCPSourceLimitReleasesCapacity(t *testing.T) {
	runtime := &Runtime{sourceHandshakes: make(map[string]int)}
	remote := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5696}
	first, ok := runtime.reserveSource(remote)
	if !ok {
		t.Fatal("first connection was not admitted")
	}
	second, ok := runtime.reserveSource(remote)
	if !ok {
		t.Fatal("second connection was not admitted")
	}
	if release, ok := runtime.reserveSource(remote); ok {
		release()
		t.Fatal("source exceeded its concurrent connection limit")
	}
	first()
	third, ok := runtime.reserveSource(remote)
	if !ok {
		t.Fatal("closed connection did not release source capacity")
	}
	second()
	third()
	if len(runtime.sourceHandshakes) != 0 {
		t.Fatalf("source counts remain after close: %v", runtime.sourceHandshakes)
	}
}

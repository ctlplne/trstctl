// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/agent/relay"
)

// M0003: PostgreSQL 14+ reports a changed client encoding only at
// ReadyForQuery. A statement that ran in an unsynced pipeline may have
// switched the encoding, so the guarded relay classifies no new statement
// text until the client syncs.
func TestM0003GuardedPostgresClassifiesNoStatementBetweenExecuteAndSync(t *testing.T) {
	client, gatewayClient := net.Pipe()
	gatewayServer, backend := net.Pipe()
	defer func() { _ = client.Close(); _ = gatewayClient.Close(); _ = gatewayServer.Close(); _ = backend.Close() }()
	deadline := time.Now().Add(10 * time.Second)
	_ = client.SetDeadline(deadline)
	_ = backend.SetDeadline(deadline)
	policy, digest := gatewayBlockPolicy(t, "postgres", []string{"DELETE"})
	sessionID := uuid.NewString()
	guard := &commandConnection{gateway: &Gateway{}, sessionID: sessionID, target: "pg-m0003", protocol: "postgres",
		connectionID: uuid.NewString(), policyDigest: digest, job: relay.Job{JobID: 43, Attempt: 1},
		policy: policy, reviewer: cr004ApprovingReviewer{sessionID: sessionID, digest: digest}, expiresAt: deadline}
	go func() { _ = relayPostgresCommands(context.Background(), gatewayClient, gatewayServer, guard, nil) }()
	// Drain what the gateway returns to the client.
	go func() { _, _ = io.Copy(io.Discard, client) }()

	readBackend := func() (byte, []byte) {
		t.Helper()
		var header [5]byte
		if _, err := io.ReadFull(backend, header[:]); err != nil {
			return 0, nil
		}
		body := make([]byte, binary.BigEndian.Uint32(header[1:])-4)
		if _, err := io.ReadFull(backend, body); err != nil {
			t.Fatal(err)
		}
		return header[0], body
	}
	// expect reads one client frame the gateway forwarded, then its Flush, and
	// answers with the acknowledgment.
	expect := func(kind byte, ack []byte) []byte {
		t.Helper()
		got, body := readBackend()
		if got != kind {
			t.Fatalf("backend received %q, want %q", got, kind)
		}
		if flush, _ := readBackend(); flush != 'H' {
			t.Fatalf("backend received %q after %q, want the gateway's Flush", flush, kind)
		}
		if _, err := backend.Write(ack); err != nil {
			t.Fatal(err)
		}
		return body
	}
	send := func(raw []byte) {
		t.Helper()
		if _, err := client.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	parse := func(sql string) []byte {
		return pgMessage('P', append(append([]byte{0}, sql...), 0, 0, 0))
	}
	bind := pgMessage('B', []byte{0, 0, 0, 0, 0, 0, 0, 0})
	execute := pgMessage('E', []byte{0, 0, 0, 0, 0})

	send(parse("SELECT 1"))
	expect('P', pgMessage('1', nil))
	send(bind)
	expect('B', pgMessage('2', nil))
	send(execute)
	expect('E', pgMessage('C', []byte("SELECT 1\x00")))

	// No Sync yet: the next statement's text must not reach PostgreSQL.
	const hidden = "SELECT 'after an unsynced execute'"
	send(parse(hidden))
	kind, body := readBackend()
	if kind == 'P' && bytes.Contains(body, []byte(hidden)) {
		t.Fatal("a statement was classified and forwarded between an Execute and ReadyForQuery")
	}
	if kind == 'P' {
		// The refusal is a marker statement PostgreSQL rejects.
		if !bytes.Contains(body, []byte("TRSTCTL_POLICY")) {
			t.Fatalf("backend received an unexpected Parse %q", body)
		}
		if flush, _ := readBackend(); flush != 'H' {
			t.Fatalf("backend received %q after the refusal, want Flush", flush)
		}
		if _, err := backend.Write(pgMessage('E', []byte("SERROR\x00C42601\x00Mrefused\x00\x00"))); err != nil {
			t.Fatal(err)
		}
		// After the client syncs and PostgreSQL reports ready, statements flow again.
		send(pgMessage('S', nil))
		if sync, _ := readBackend(); sync != 'S' {
			t.Fatalf("backend received %q, want Sync", sync)
		}
		if _, err := backend.Write(pgMessage('Z', []byte{'I'})); err != nil {
			t.Fatal(err)
		}
		send(parse("SELECT 2"))
		if forwarded := expect('P', pgMessage('1', nil)); !bytes.Contains(forwarded, []byte("SELECT 2")) {
			t.Fatalf("statement after Sync was not forwarded: %q", forwarded)
		}
	}
}

func TestM0003PostgresFencesEncodingAndSettingWriters(t *testing.T) {
	for _, sql := range []string{
		"SELECT set_config('client_encoding', 'SJIS', false)",
		"SELECT pg_catalog.SET_CONFIG('search_path', 'x', false)",
		"UPDATE pg_settings SET setting = 'SJIS' WHERE name = 'client_encoding'",
		"SELECT 'client_encoding'",
		`SELECT "Client_Encoding" FROM t`,
		"SELECT 1 /* pg_settings */",
	} {
		operations, err := accessrules.PostgresRuleOperations([]byte(sql))
		if err != nil {
			continue // refused as uninspectable before the fence
		}
		if !accessrules.UnsupportedPostgresControlStatement([]byte(sql), operations) {
			t.Errorf("guarded session accepted %q", sql)
		}
	}
	for _, sql := range []string{"SELECT 1", "SELECT name FROM settings", "UPDATE t SET config = 1"} {
		operations, err := accessrules.PostgresRuleOperations([]byte(sql))
		if err != nil {
			t.Fatal(err)
		}
		if accessrules.UnsupportedPostgresControlStatement([]byte(sql), operations) {
			t.Errorf("guarded session refused ordinary statement %q", sql)
		}
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
)

// C0258: one finding with a NUL byte is refused and counted; the valid
// finding in the same report is still recorded. A report with nothing valid
// keeps its InvalidArgument answer.
func TestC0258InventoryRecordsGoodFindingsAroundOneBadOne(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	a := enrollAgent(t, h, "c0258-agent", "agent.trstctl.local")
	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)
	registerInventoryAgent(t, client)

	resp, err := client.ReportInventory(t.Context(), &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{
		{Kind: "api_key", Ref: "bad\x00ref", Fingerprint: "fp-bad"},
		{Kind: "api_key", Ref: "good-one", Fingerprint: "fp-good"},
	}})
	if err != nil {
		t.Fatalf("mixed report refused as a whole: %v", err)
	}
	if resp.Recorded != 1 || resp.Rejected != 1 {
		t.Fatalf("response = %+v, want 1 recorded and 1 rejected", resp)
	}
	_, err = client.ReportInventory(t.Context(), &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{
		{Kind: "api_key", Ref: "bad\x00ref", Fingerprint: "fp-bad"},
	}})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("all-bad report = %v, want InvalidArgument", err)
	}
}

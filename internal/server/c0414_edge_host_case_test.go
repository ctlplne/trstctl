// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// C0414: a delegation minted for a host whose name differs from the calling
// agent's only in case is another host's delegation. The agent reaches nothing.
func TestC0414EdgeJournalHostMatchIsExact(t *testing.T) {
	ctx := context.Background()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost})
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "edge-test", Status: "active"}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	variant := strings.ToUpper(h.agent)
	if variant == h.agent {
		t.Skip("the harness agent name has no case to vary")
	}
	_, certPEM, keyPEM := edgeJournalDelegation(t, h, variant)
	leaf, err := crypto.IssueEdgeLeaf(certPEM, keyPEM, crypto.EdgeLeafRequest{CommonName: "v.edge.example.test", DNSNames: []string{"v.edge.example.test"}, TTL: time.Hour}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// With no delegation of its own the agent is refused outright; where an
	// earlier test left it one, the variant host's leaf is rejected and never
	// reconciled.
	resp, err := h.client.ReportEdgeJournal(ctx, &transport.EdgeJournalRequest{CertificatesPEM: []string{string(leaf.CertificatePEM)}})
	if status.Code(err) == codes.PermissionDenied {
		return
	}
	if err != nil || resp.Reconciled != 0 || resp.Already != 0 || resp.Violations != 0 || resp.Rejected != 1 {
		t.Fatalf("a journal for a case variant of this host = %+v, %v; want it refused or the leaf rejected", resp, err)
	}
}

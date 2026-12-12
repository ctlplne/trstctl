// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/pqc/compatlab"
)

// Pin the readiness key via the fixture's signer connection before the
// pilot exists. Never learn which public key to trust from its own report.
func startApplicationPilot(t *testing.T, h *roleHarness, serverName string, cert cbom.CatalogCertificate, backends []*cloudLoadBalancer) (*cbom.PilotPlan, func(func())) {
	t.Helper()
	ctx := t.Context()
	token := seedScopedToken(t, h.store, h.tenant, "discovery:write", "risk:read")
	issuer := h.srv.revoc.caID
	initial, err := compatlab.BuildReport(h.tenant, issuer, compatlab.Cohort{Name: "independent key enrollment", Targeted: []string{"enrollment"}}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := compatlab.SignReport(ctx, h.signer.Client(), initial, "")
	if err != nil {
		t.Fatal(err)
	}
	plan := &cbom.PilotPlan{AuthorityID: issuer, KeyDigest: "sha256:" + crypto.SHA256Hex(enrolled.PublicKeyDER)}
	targets := []map[string]any{}
	for i, target := range cert.Targets {
		targets = append(targets, map[string]any{"target_id": target.TargetID, "address": backends[i].addr, "server_name": serverName, "fingerprint": cert.Fingerprint})
	}
	status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/pqc/pilots", token, "orders-client-pilot", map[string]any{
		"name": "orders restore", "authority_id": issuer, "require_observed_traffic": true,
		"waves": []map[string]any{{"name": "canary", "targets": targets[:1]}, {"name": "remaining", "targets": targets[1:]}},
	})
	var started servedPQCPilot
	if status != 201 || json.Unmarshal(body, &started) != nil || started.ID == "" {
		t.Fatalf("start orders pilot returned HTTP %d", status)
	}
	plan.ID = started.ID
	finish := func(restart func()) {
		t.Helper()
		var observer *transport.AgentClient
		for wave, group := range [][]map[string]any{targets[:1], targets[1:]} {
			probeWaveAsRelay(t, ctx, h, plan.ID, wave+1)
			pending := getServedPilot(t, h, token, plan.ID)
			if pending.Waves[wave].Status != "awaiting_traffic" {
				t.Fatalf("pilot wave %d status %s", wave+1, pending.Waves[wave].Status)
			}
			if wave == 0 {
				restart()
				resumed := getServedPilot(t, h, token, plan.ID)
				if resumed.Status != "running" || resumed.CurrentWave != 1 || len(resumed.Waves) != 2 || resumed.Waves[0].Status != "awaiting_traffic" || len(resumed.Waves[0].Results) != 1 || len(resumed.Waves[1].Results) != 0 {
					t.Fatalf("canary did not survive restart at its traffic check: %+v", resumed.Waves)
				}
				observerAgent := enrollAgentWithRoles(t, h.servedHarness, "orders-observer", h.serverName, []string{mtls.AgentRoleObserver})
				creds, err := observerAgent.Credentials()
				if err != nil {
					t.Fatal(err)
				}
				conn, err := transport.Dial(h.channelAddr, creds)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				observer = transport.NewAgentClient(conn)
				registerInventoryAgent(t, observer)

			}
			// An enrolled observer supplies a stand-in TLS 1.2 traffic record.
			// This does not identify the software on the other side.
			for _, target := range group {
				address := target["address"].(string)
				metadata := map[string]string{"protocol": "tls", "server": address, "server_name": serverName, "tls_version": "TLSv1.2", "group": "x25519", "pq_hybrid": "false", "certificate_visible": "true", "last_seen": time.Now().UTC().Format(time.RFC3339), "payload_stored": "false"}
				ack, err := observer.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "network-observer", Findings: []transport.InventoryFinding{{
					Kind: "tls_handshake", Ref: "tls " + address + " TLSv1.2 x25519 " + cert.Fingerprint[:16], Fingerprint: cert.Fingerprint, Provenance: "network-observer:eth1", RiskScore: 10, Metadata: metadata,
				}}})
				if err != nil || ack.Recorded != 1 {
					t.Fatalf("traffic observation: %v", err)
				}
			}
			if err := h.srv.CheckMigrationTrafficOnce(ctx, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
		}
		complete := getServedPilot(t, h, token, plan.ID)
		var signed compatlab.SignedReport
		if json.Unmarshal(complete.SignedReport, &signed) != nil || signed.Report.Verdict.Summary != complete.VerdictSummary ||
			complete.VerdictSummary != "Ready. The relay verified the expected certificate on all 3 listeners. Observers reported traffic on each one." {
			t.Fatalf("live and signed verdicts must describe the relay and observer: %q", complete.VerdictSummary)
		}
		if complete.Status != "completed" || len(complete.SignedReport) == 0 {
			t.Fatalf("pilot status %s", complete.Status)
		}
	}
	return plan, finish
}

// Restart the HTTP API and agent channel. The durable store, event log,
// signer and previously enrolled relay identity stay in place.
func restartApplicationControlPlane(t *testing.T, h *roleHarness, deps Deps) {
	t.Helper()
	h.stopChannel()
	h.ts.Close()
	srv, err := Build(t.Context(), deps)
	if err != nil {
		t.Fatalf("rebuild during application review: %v", err)
	}
	cleanupServedServer(t, srv)
	h.srv = srv
	h.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(h.ts.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveAgentChannel(ctx, ln)
	}()
	h.stopChannel = func() { cancel(); <-done }
	t.Cleanup(h.stopChannel)
	h.channelAddr = ln.Addr().String()
	creds, err := h.identity.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(h.channelAddr, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	h.client = transport.NewAgentClient(conn)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "orders-test", Status: "active"}); err != nil {
		t.Fatalf("reconnect enrolled relay: %v", err)
	}
}

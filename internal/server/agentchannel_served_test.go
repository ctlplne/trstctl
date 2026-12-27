// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/destination"
	"trstctl.com/trstctl/internal/agent/destination/certstore"
	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/sshdiscovery"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	cryptoca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/jks"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/sshinv"
	"trstctl.com/trstctl/internal/store"
)

func registerInventoryAgent(t *testing.T, client *transport.AgentClient) {
	t.Helper()
	if _, err := client.Heartbeat(t.Context(), &transport.HeartbeatRequest{
		Version: "inventory-test", Status: "active",
	}); err != nil {
		t.Fatalf("register inventory agent: %v", err)
	}
}

func TestAgentInventoryRejectsPoisonBatchBeforeAnyDiscoveryEvent(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	a := enrollAgent(t, h, "inventory-bounds-agent", "agent.trstctl.local")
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
	before := servedEventCount(t, h, projections.EventDiscoverySourceUpserted)
	for _, request := range []*transport.InventoryRequest{
		{SourceKind: "filesystem"},
		{SourceKind: "filesystem", FilesystemScope: "/untrusted/path"},
		{SourceKind: "filesystem", FilesystemIncomplete: true},
		{SourceKind: "other", FilesystemScope: strings.Repeat("a", 64)},
		{SourceKind: "filesystem", FilesystemScope: strings.Repeat("a", 64), Findings: []transport.InventoryFinding{{Kind: "api_key", Ref: "one", Fingerprint: "fp"}}},
	} {
		if _, err := client.ReportInventory(t.Context(), request); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid filesystem scope accepted: %v", err)
		}
	}

	// A batch with nothing valid is refused whole, before any event.
	for _, findings := range [][]transport.InventoryFinding{
		{{Kind: "api_key", Ref: strings.Repeat("r", 1025), Fingerprint: "fp"}},
		{{Kind: "api_key", Ref: strings.Repeat("r", 1025), Fingerprint: "fp"},
			{Kind: "api_key", Ref: strings.Repeat("s", 1025), Fingerprint: "fp"}},
	} {
		_, err := client.ReportInventory(t.Context(), &transport.InventoryRequest{SourceKind: "filesystem", Findings: findings})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("poison inventory status = %v, want InvalidArgument", err)
		}
		if got := servedEventCount(t, h, projections.EventDiscoverySourceUpserted); got != before {
			t.Fatalf("invalid batch appended a discovery source event: before=%d after=%d", before, got)
		}
	}
	if _, err := client.ReportInventory(t.Context(), &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{{Kind: "api_key", Ref: "service-a", Fingerprint: "fp"}}}); err != nil {
		t.Fatalf("valid inventory after rejection: %v", err)
	}
	// C0258: a repeated key in an otherwise valid batch is refused on its own;
	// the first one is recorded.
	resp, err := client.ReportInventory(t.Context(), &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{
		{Kind: "api_key", Ref: "service-b", Fingerprint: "fp", Provenance: "first"},
		{Kind: "api_key", Ref: "service-b", Fingerprint: "fp", Provenance: "changed"},
	}})
	if err != nil || resp.Recorded != 1 || resp.Rejected != 1 {
		t.Fatalf("mixed inventory = %+v, %v; want 1 recorded and 1 rejected", resp, err)
	}
}

// withAgentChannel enables the served agent steady-state mTLS gRPC channel
// (WIRE-004 / OPS-005) on a served harness. The channel binds an ephemeral port via
// serveAgentChannel in the test, so AgentChannelAddr is not bound here.
func withAgentChannel(d *Deps) {
	d.EnableAgentChannel = true
	d.AgentChannelPublicAddress = "agent.trstctl.local:19443"
	d.AgentChannelServerName = "agent.trstctl.local"
	d.AgentHeartbeatInterval = 15 * time.Second
}

// channelClientAdapter adapts a *transport.AgentClient to agent.ChannelClient for the
// test (the same shape cmd/trstctl-agent uses).
type channelClientAdapter struct{ c *transport.AgentClient }

func (a channelClientAdapter) Heartbeat(ctx context.Context, req *agent.HeartbeatRequest) (*agent.HeartbeatResponse, error) {
	resp, err := a.c.Heartbeat(ctx, &transport.HeartbeatRequest{
		AgentID: req.AgentID, Version: req.Version, Status: req.Status, CertSerial: req.CertSerial, Inventory: req.Inventory,
	})
	if err != nil {
		return nil, err
	}
	return &agent.HeartbeatResponse{TenantID: resp.TenantID, NextHeartbeatSeconds: resp.NextHeartbeatSeconds}, nil
}

func (a channelClientAdapter) Renew(ctx context.Context, req *agent.RenewRequest) (*agent.RenewResponse, error) {
	resp, err := a.c.Renew(ctx, &transport.RenewRequest{CSRDER: req.CSRDER})
	if err != nil {
		return nil, err
	}
	return &agent.RenewResponse{CertChainPEM: resp.CertChainPEM, NotAfterUnix: resp.NotAfterUnix}, nil
}

func (a channelClientAdapter) ReportInventory(ctx context.Context, req *agent.InventoryRequest) (*agent.InventoryResponse, error) {
	findings := make([]transport.InventoryFinding, 0, len(req.Findings))
	for _, f := range req.Findings {
		findings = append(findings, transport.InventoryFinding{
			Kind: f.Kind, Ref: f.Ref, Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: f.Metadata,
		})
	}
	resp, err := a.c.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: req.SourceKind, Findings: findings})
	if err != nil {
		return nil, err
	}
	return &agent.InventoryResponse{TenantID: resp.TenantID, RunID: resp.RunID, Recorded: resp.Recorded, Rejected: resp.Rejected}, nil
}

// TestServedAgentSSHInventoryAuthorizedKeysEndToEnd is the P-6cbd64b2
// reproduction wall. A real configured on-host collector parses an
// authorized_keys grant, sends metadata over the shipped mTLS agent RPC, and
// the event projection makes it visible in the tenant's SSH fleet API. Another
// tenant cannot see the grant.
func TestServedAgentSSHInventoryAuthorizedKeysEndToEnd(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	t.Cleanup(chCancel)
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })

	a := enrollAgent(t, h, "edge-agent-ssh-inventory", "agent.trstctl.local")
	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)

	authorizedKeys := filepath.Join(t.TempDir(), "authorized_keys")
	const grant = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPexCbv5HmN6JhIN7b1GaDxkyWFY3uSrHBvKdlQYHONt"
	if err := os.WriteFile(authorizedKeys, []byte(grant+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := sshdiscovery.New(sshdiscovery.Config{
		AuthorizedKeysPaths: []string{authorizedKeys},
	}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Source != sshinv.SourceAuthorizedKeys || !found[0].StandingAccess || !found[0].Orphaned {
		t.Fatalf("collector result = %+v, want one orphaned standing grant", found)
	}
	wireFindings := make([]transport.InventoryFinding, 0, len(found))
	for _, f := range found {
		wireFindings = append(wireFindings, transport.InventoryFinding{
			Kind:        "ssh_key",
			Ref:         f.Location,
			Provenance:  f.Source + ":" + f.Location + ":" + f.Fingerprint,
			Fingerprint: f.Fingerprint,
			RiskScore:   90,
			Metadata: map[string]string{
				"source": f.Source, "location": f.Location, "key_type": f.KeyType,
				"comment": f.Comment, "standing_access": "true", "orphaned": "true",
				"key_bytes": "not_collected",
			},
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registerInventoryAgent(t, client)
	inv, err := client.ReportInventory(ctx, &transport.InventoryRequest{
		SourceKind: sshdiscovery.SourceKind,
		Findings:   wireFindings,
	})
	if err != nil {
		t.Fatalf("report SSH inventory: %v", err)
	}
	if inv.TenantID != h.tenant || inv.Recorded != 1 || inv.Rejected != 0 {
		t.Fatalf("inventory response = %+v", inv)
	}

	tokA := seedScopedToken(t, h.store, h.tenant, "certs:read")
	statusCode, body := secretsReq(t, h, http.MethodGet, "/api/v1/ssh/fleet", tokA, nil)
	if statusCode != http.StatusOK {
		t.Fatalf("tenant A fleet: status %d body %s", statusCode, body)
	}
	var fleet struct {
		Hosts []struct {
			Location     string   `json:"location"`
			StandingKeys int      `json:"standing_keys"`
			OrphanedKeys int      `json:"orphaned_keys"`
			Sources      []string `json:"sources"`
		} `json:"hosts"`
		StandingKeyCount int `json:"standing_key_count"`
		OrphanedKeyCount int `json:"orphaned_key_count"`
	}
	if err := json.Unmarshal(body, &fleet); err != nil {
		t.Fatalf("decode tenant A fleet: %v (%s)", err, body)
	}
	if len(fleet.Hosts) != 1 || fleet.Hosts[0].Location != authorizedKeys ||
		fleet.Hosts[0].StandingKeys != 1 || fleet.Hosts[0].OrphanedKeys != 1 ||
		fleet.StandingKeyCount != 1 || fleet.OrphanedKeyCount != 1 {
		t.Fatalf("tenant A fleet = %+v", fleet)
	}

	const tenantB = "22222222-2222-2222-2222-222222222222"
	registerServedTenantID(t, h, tenantB, "SSH inventory neighbor")
	tokB := seedScopedToken(t, h.store, tenantB, "certs:read")
	statusCode, body = secretsReq(t, h, http.MethodGet, "/api/v1/ssh/fleet", tokB, nil)
	if statusCode != http.StatusOK {
		t.Fatalf("tenant B fleet: status %d body %s", statusCode, body)
	}
	var fleetB struct {
		HostCount int `json:"host_count"`
		KeyCount  int `json:"key_count"`
	}
	if err := json.Unmarshal(body, &fleetB); err != nil {
		t.Fatalf("decode tenant B fleet: %v (%s)", err, body)
	}
	if fleetB.HostCount != 0 || fleetB.KeyCount != 0 {
		t.Fatalf("cross-tenant SSH inventory leak: %+v body %s", fleetB, body)
	}
}

// enrollAgent issues a one-time bootstrap token through the served enrollment
// authority and bootstraps an in-memory agent (key generated locally, only the CSR
// submitted), returning the agent and its mTLS credentials. The issued certificate is
// signed by the SAME signer-custodied agent CA the channel trusts (WIRE-004), so the
// agent can connect to the steady-state channel with the cert it bootstrap-enrolled.
func enrollAgent(t *testing.T, h *servedHarness, cn, serverName string) *agent.Agent {
	t.Helper()
	return enrollAgentWithRoles(t, h, cn, serverName, nil)
}

// enrollAgentWithRoles enrolls an agent whose bootstrap token carries a capability
// grant (epic A2), so a test can hold a real network-role certificate rather than
// asserting against a hand-built one.
func enrollAgentWithRoles(t *testing.T, h *servedHarness, cn, serverName string, roles []string) *agent.Agent {
	t.Helper()
	return enrollAgentPinned(t, h, cn, serverName, roles, "")
}

// enrollAgentPinned is enrollAgentWithRoles with a token pinned to one agent
// name, which an agent named by a registration entry must use.
func enrollAgentPinned(t *testing.T, h *servedHarness, cn, serverName string, roles []string, pinned string) *agent.Agent {
	t.Helper()
	prepareServedAgentTenant(t, h)
	ctx := context.Background()
	tok, err := h.srv.agentEnroll.IssueBootstrapTokenWithRoles(ctx, h.tenant, pinned, roles)
	if err != nil {
		t.Fatalf("issue bootstrap token: %v", err)
	}
	a := agent.New(agent.Config{
		CommonName:     cn,
		BootstrapToken: tok,
		ServerName:     serverName,
		ServerCAPEM:    h.srv.AgentCACertPEM(),
		Version:        "test-1.0",
	}, &bootstrapOnlyEnroller{a: h.srv.agentEnroll})
	if err := a.Bootstrap(ctx); err != nil {
		t.Fatalf("agent bootstrap: %v", err)
	}
	return a
}

// heartbeatEnrolledAgent records real fleet presence through the served mTLS
// channel. Bootstrap proves the certificate role grant; the heartbeat is the
// separate step that makes the enrolled agent eligible for relay-owned work.
func heartbeatEnrolledAgent(t *testing.T, h *servedHarness, a *agent.Agent) {
	t.Helper()
	if !h.srv.AgentChannelServed() {
		t.Fatal("agent channel is not served")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })

	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	hbCtx, hbCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer hbCancel()
	if _, err := a.Heartbeat(hbCtx, channelClientAdapter{transport.NewAgentClient(conn)}, nil); err != nil {
		t.Fatalf("heartbeat enrolled agent: %v", err)
	}
}

// bootstrapOnlyEnroller drives the agent's bootstrap directly through the served
// enrollment authority (in-process, no HTTP), so the e2e test gets a cert signed by
// the served agent CA without standing up the HTTP enroll route. Renewal over this
// path is unused (the test renews over the gRPC channel).
type bootstrapOnlyEnroller struct {
	a interface {
		EnrollBootstrap(ctx context.Context, token []byte, csrDER []byte) ([]byte, error)
	}
}

func (e *bootstrapOnlyEnroller) EnrollBootstrap(ctx context.Context, token []byte, csrDER []byte) ([]byte, error) {
	return e.a.EnrollBootstrap(ctx, token, csrDER)
}
func (e *bootstrapOnlyEnroller) EnrollRenewal(ctx context.Context, csrDER []byte) ([]byte, error) {
	return nil, context.Canceled // unused in the channel e2e
}

// TestServedAgentChannelEndToEnd is the WIRE-004 / OPS-005 acceptance proof: the SERVED
// control plane mounts the agent steady-state mTLS gRPC channel, an enrolled agent
// connects over mutual TLS with the cert it bootstrap-enrolled, heartbeats (the server
// records it tenant-scoped, AN-1, and emits an event, AN-2), and renews its own
// certificate (a NEW cert is minted through the signer-custodied agent CA, AN-3/AN-4,
// idempotent AN-5, event-sourced AN-2). It MUST fail pre-wiring (no served listener /
// no agent RPCs) and PASS after. An untrusted/unpinned client is rejected.
func TestServedAgentChannelEndToEnd(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)

	// Wire-in assertions: the channel is served and the agent CA is signer-custodied.
	if !h.srv.AgentChannelServed() {
		t.Fatal("agent channel is not served — wire-in failed (WIRE-004)")
	}
	if !h.srv.OutOfProcessAgentCA() {
		t.Fatal("agent CA key is not held by the out-of-process signer — AN-4 violated (WIRE-004)")
	}

	// Serve the channel on an ephemeral listener (RunAgentChannel binds the configured
	// :9443; the test uses its own port so siblings don't collide).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	t.Cleanup(chCancel)
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })
	addr := ln.Addr().String()

	const serverName = "agent.trstctl.local"
	a := enrollAgent(t, h, "edge-agent-1", serverName)
	oldSerial := a.CertificateSerial()
	if oldSerial == "" {
		t.Fatal("agent has no bootstrap certificate")
	}

	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(addr, creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ch := channelClientAdapter{transport.NewAgentClient(conn)}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	assertHeartbeatChecklist := func(want bool) {
		t.Helper()
		facts, err := h.store.TenantSetupChecklistFor(ctx, h.tenant)
		if err != nil || facts.AgentSeen != want {
			t.Fatalf("setup checklist heartbeat = %v, want %v: %v", facts.AgentSeen, want, err)
		}
	}
	assertHeartbeatChecklist(false)
	// 1) Heartbeat: the server records the agent under its certificate-derived tenant.
	hbResp, err := a.Heartbeat(ctx, ch, map[string]int64{"certs": 3})
	if err != nil {
		t.Fatalf("heartbeat over mTLS channel failed: %v", err)
	}
	if hbResp.TenantID != h.tenant {
		t.Fatalf("heartbeat tenant = %q, want the agent's cert tenant %q (AN-1)", hbResp.TenantID, h.tenant)
	}
	assertHeartbeatChecklist(true)
	// AN-1: the agent is recorded, tenant-scoped (only under its own tenant).
	agents, err := h.store.ListAgentsPage(ctx, h.tenant, nil, store.ZeroUUID, 20)
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	found := false
	for _, ag := range agents {
		if ag.Name == "edge-agent-1" {
			found = true
			if ag.Version != "test-1.0" {
				t.Errorf("recorded agent version = %q, want test-1.0", ag.Version)
			}
		}
	}
	if !found {
		t.Fatal("heartbeat did not record the agent in its tenant (AN-1)")
	}
	if !h.hasEvent(t, "agent.heartbeat") {
		t.Error("no agent.heartbeat event — the heartbeat was not event-sourced (AN-2)")
	}
	scrapeToken := strings.Repeat("a", 64)
	h.srv.metricsTokenDigest = crypto.SHA256Sum([]byte(scrapeToken))
	metrics := httptest.NewRecorder()
	metricsRequest := httptest.NewRequest("GET", "/metrics", nil)
	metricsRequest.Header.Set("Authorization", "Bearer "+scrapeToken)
	h.srv.Handler().ServeHTTP(metrics, metricsRequest)
	if !strings.Contains(metrics.Body.String(), `trstctl_agent_heartbeats_total{result="success"} 1`) {
		t.Fatalf("served /metrics did not expose successful agent heartbeat count:\n%s", metrics.Body.String())
	}

	// 2) Renew: a NEW certificate is minted through the signer-custodied agent CA.
	if err := a.RenewOverChannel(ctx, ch); err != nil {
		t.Fatalf("renew over channel failed: %v", err)
	}
	newSerial := a.CertificateSerial()
	if newSerial == "" || newSerial == oldSerial {
		t.Fatalf("renewal did not mint a new certificate (old=%s new=%s)", oldSerial, newSerial)
	}
	// The renewed cert chains to the agent CA and carries the same tenant SPIFFE SAN.
	leafDER, err := mtls.FirstCertDER(a.CertificatePEM())
	if err != nil {
		t.Fatalf("renewed cert PEM: %v", err)
	}
	tenantFromCert, err := mtls.TenantFromClientCert(leafDER)
	if err != nil {
		t.Fatalf("renewed cert tenant SAN: %v", err)
	}
	if tenantFromCert != h.tenant {
		t.Fatalf("renewed cert tenant = %q, want %q (AN-1)", tenantFromCert, h.tenant)
	}
	if err := crypto.VerifyLeafSignedByCA(leafDER, h.srv.agentCACertDER); err != nil {
		t.Fatalf("renewed cert does not chain to the agent CA: %v", err)
	}
	if !h.hasEvent(t, "agent.cert.renewed") {
		t.Error("no agent.cert.renewed event — the renewal was not event-sourced (AN-2)")
	}

	// 3) AN-5: a RETRIED renewal over the SAME presented certificate with the SAME CSR
	// returns the ORIGINAL minted chain rather than minting a second certificate. We
	// re-dial with the agent's CURRENT (already-renewed) cert so the presented serial is
	// stable across the two calls, submit one fixed CSR twice, and require identical
	// responses.
	creds2, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn2, err := transport.Dial(addr, creds2)
	if err != nil {
		t.Fatalf("re-dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn2.Close() })
	rawClient := transport.NewAgentClient(conn2)
	csrDER := newAgentCSR(t, "edge-agent-1")
	first, err := rawClient.Renew(ctx, &transport.RenewRequest{CSRDER: csrDER})
	if err != nil {
		t.Fatalf("first idempotent renew: %v", err)
	}
	second, err := rawClient.Renew(ctx, &transport.RenewRequest{CSRDER: csrDER})
	if err != nil {
		t.Fatalf("second idempotent renew: %v", err)
	}
	if string(first.CertChainPEM) != string(second.CertChainPEM) {
		t.Fatal("a retried renewal (same presented cert + CSR) minted a DIFFERENT certificate — AN-5 idempotency violated")
	}

	// A different key for the same certificate is a second renewal: the certificate
	// signed for the first key was never used, so it ends and this one replaces it.
	differentCSR := newAgentCSR(t, "edge-agent-1")
	replacement, err := rawClient.Renew(ctx, &transport.RenewRequest{CSRDER: differentCSR})
	if err != nil || string(replacement.CertChainPEM) == string(first.CertChainPEM) {
		t.Fatalf("second renewal of an unused successor = %v", err)
	}
	ended, err := mtls.FirstCertDER(first.CertChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(ended)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := h.store.AgentCertRevoked(ctx, h.tenant, agentRowID(h.tenant, "edge-agent-1"), info.SerialNumber, info.SHA256Fingerprint)
	if err != nil || !revoked {
		t.Fatalf("the replaced certificate is not ended: %v, %v", revoked, err)
	}
}

func TestAgentCertRevocationIsEventSourced(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	const (
		serverName = "agent.trstctl.local"
		agentName  = "edge-agent-revocation-source"
	)
	a := enrollAgent(t, h, agentName, serverName)
	serial := a.CertificateSerial()
	leafDER, err := mtls.FirstCertDER(a.CertificatePEM())
	if err != nil {
		t.Fatalf("agent certificate PEM: %v", err)
	}
	fingerprint, err := mtls.CertFingerprintSHA256(leafDER)
	if err != nil {
		t.Fatalf("agent cert fingerprint: %v", err)
	}
	agentID := agentRowID(h.tenant, agentName)
	token := seedScopedToken(t, h.store, h.tenant, "agents:write")

	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/"+agentID+"/cert-revocations", token, "agent-revoke-event-sourced", map[string]any{
		"agent":       agentName,
		"serial":      strings.ToUpper(serial),
		"fingerprint": "sha256:" + fingerprint,
		"reason":      "lost host",
	})
	if code != http.StatusCreated {
		t.Fatalf("revoke agent cert: status %d body %s", code, body)
	}
	retryCode, retryBody := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/agents/"+agentID+"/cert-revocations", token,
		"agent-revoke-second-key", map[string]any{
			"agent": agentName, "serial": serial,
			"fingerprint": fingerprint, "reason": "later reason must not replace first",
		})
	if retryCode != http.StatusCreated || !bytes.Equal(retryBody, body) {
		t.Fatalf("same certificate selector returned a different receipt: first=%d %s retry=%d %s",
			code, body, retryCode, retryBody)
	}
	var revocationEvents int
	if err := h.log.Replay(context.Background(), 0, func(e events.Event) error {
		if e.TenantID == h.tenant && e.Type == projections.EventAgentCertRevoked {
			revocationEvents++
		}
		return nil
	}); err != nil || revocationEvents != 1 {
		t.Fatalf("second key emitted another revocation: events=%d err=%v", revocationEvents, err)
	}
	if !h.hasEvent(t, projections.EventAgentCertRevoked) {
		t.Fatal("agent certificate revocation did not emit agent.cert.revoked")
	}
	revoked, err := h.store.AgentCertRevoked(context.Background(), h.tenant, agentID, serial, fingerprint)
	if err != nil {
		t.Fatalf("query projected revocation: %v", err)
	}
	if !revoked {
		t.Fatal("agent certificate revocation event was not projected into the deny-list")
	}

	if err := projections.New(h.store).Rebuild(context.Background(), h.log); err != nil {
		t.Fatalf("rebuild read model: %v", err)
	}
	revoked, err = h.store.AgentCertRevoked(context.Background(), h.tenant, agentID, serial, fingerprint)
	if err != nil {
		t.Fatalf("query rebuilt revocation: %v", err)
	}
	if !revoked {
		t.Fatal("rebuilt read model lost the agent certificate revocation")
	}
}

func TestServedAgentChannelCanonicalSerialRevocation(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	if !h.srv.AgentChannelServed() {
		t.Fatal("agent channel is not served - wire-in failed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })

	const (
		serverName = "agent.trstctl.local"
		agentName  = "edge-agent-revoked"
	)
	a := enrollAgent(t, h, agentName, serverName)
	agentID := agentRowID(h.tenant, agentName)
	token := seedScopedToken(t, h.store, h.tenant, "agents:write")
	invalidCode, invalidBody := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/agents/"+agentID+"/cert-revocations", token,
		"agent-serial-format", map[string]any{"serial": "invalid-serial"})
	if invalidCode != http.StatusBadRequest {
		t.Fatalf("invalid serial status=%d body=%s, want 400", invalidCode, invalidBody)
	}
	unknownCode, unknownBody := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/agents/"+agentID+"/cert-revocations", token,
		"agent-serial-binding", map[string]any{"serial": "1"})
	if unknownCode != http.StatusBadRequest || servedEventCount(t, h, projections.EventAgentCertRevoked) != 0 {
		t.Fatalf("unmatched serial status=%d body=%s, want 400 and no revocation event", unknownCode, unknownBody)
	}
	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/"+agentID+"/cert-revocations", token, "agent-revoked-cert-rejected", map[string]any{
		"agent":  agentName,
		"serial": "0" + strings.ToUpper(a.CertificateSerial()),
		"reason": "compromised host",
	})
	if code != http.StatusCreated {
		t.Fatalf("revoke agent cert: status %d body %s", code, body)
	}
	var receipt struct {
		Serial string `json:"serial"`
	}
	if err := json.Unmarshal(body, &receipt); err != nil || receipt.Serial != a.CertificateSerial() {
		t.Fatalf("canonical revocation receipt serial=%q err=%v, want %q", receipt.Serial, err, a.CertificateSerial())
	}

	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)

	before := servedEventCount(t, h, projections.EventAgentHeartbeat)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: "attacker-controlled", Version: "test-1.0", Status: "active"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked agent heartbeat error = %v, want PermissionDenied", err)
	}
	after := servedEventCount(t, h, projections.EventAgentHeartbeat)
	if after != before {
		t.Fatalf("revoked heartbeat appended %d heartbeat events, want 0", after-before)
	}
}

func TestServedAgentOffboardingTombstonesAndRejectsMTLSCert(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	if !h.srv.AgentChannelServed() {
		t.Fatal("agent channel is not served - wire-in failed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })

	const (
		serverName = "agent.trstctl.local"
		agentName  = "edge-agent-offboarded"
	)
	a := enrollAgent(t, h, agentName, serverName)
	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: agentName, Version: "test-1.0", Status: "active"}); err != nil {
		t.Fatalf("initial heartbeat: %v", err)
	}

	agentID := agentRowID(h.tenant, agentName)
	token := seedScopedToken(t, h.store, h.tenant, "agents:write", "agents:read")
	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/"+agentID+"/offboard", token, "agent-offboard-journey-003", map[string]any{
		"reason": "host decommissioned",
	})
	if code != http.StatusOK {
		t.Fatalf("offboard agent: status %d body %s", code, body)
	}
	if !h.hasEvent(t, "agent.offboarded") {
		t.Fatal("agent offboarding did not emit agent.offboarded")
	}

	statusCode, listBody := secretsReq(t, h, http.MethodGet, "/api/v1/agents", token, nil)
	if statusCode != http.StatusOK {
		t.Fatalf("list agents after offboard: status %d body %s", statusCode, listBody)
	}
	var listed struct {
		Agents []struct {
			ID             string `json:"id"`
			Name           string `json:"name"`
			Status         string `json:"status"`
			OffboardedAt   string `json:"offboarded_at"`
			OffboardedBy   string `json:"offboarded_by"`
			OffboardReason string `json:"offboard_reason"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(listBody, &listed); err != nil {
		t.Fatalf("decode listed agents: %v (%s)", err, listBody)
	}
	var tombstone *struct {
		ID             string `json:"id"`
		Name           string `json:"name"`
		Status         string `json:"status"`
		OffboardedAt   string `json:"offboarded_at"`
		OffboardedBy   string `json:"offboarded_by"`
		OffboardReason string `json:"offboard_reason"`
	}
	for i := range listed.Agents {
		if listed.Agents[i].ID == agentID {
			tombstone = &listed.Agents[i]
			break
		}
	}
	if tombstone == nil {
		t.Fatalf("offboarded agent row disappeared instead of remaining as a tombstone: %+v", listed.Agents)
	}
	if tombstone.Name != agentName || tombstone.Status != "offboarded" || tombstone.OffboardedAt == "" || tombstone.OffboardReason != "host decommissioned" {
		t.Fatalf("agent tombstone = %+v, want name/status/offboarding evidence", *tombstone)
	}

	before := servedEventCount(t, h, projections.EventAgentHeartbeat)
	_, err = client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: agentName, Version: "test-1.0", Status: "active"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("offboarded agent heartbeat error = %v, want PermissionDenied", err)
	}
	after := servedEventCount(t, h, projections.EventAgentHeartbeat)
	if after != before {
		t.Fatalf("offboarded heartbeat appended %d heartbeat events, want 0", after-before)
	}
}

// TestServedAgentInventoryOverChannelPopulatesDiscoveryAndGraph is the DISC-01
// acceptance proof: an enrolled agent reports host inventory over the served mTLS
// channel, the control plane derives the tenant from the verified client certificate
// (AN-1), records the findings through discovery events (AN-2), and exposes them
// through served discovery inventory and the credential graph. The findings carry
// only identifiers and metadata, never secret values.
func TestServedAgentInventoryOverChannelPopulatesDiscoveryAndGraph(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	if !h.srv.AgentChannelServed() {
		t.Fatal("agent channel is not served - wire-in failed")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	t.Cleanup(chCancel)
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })

	const serverName = "agent.trstctl.local"
	a := enrollAgent(t, h, "edge-agent-inventory", serverName)
	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registerInventoryAgent(t, client)
	inv, err := client.ReportInventory(ctx, &transport.InventoryRequest{
		SourceKind: "filesystem",
		Findings: []transport.InventoryFinding{
			{
				Kind:        "x509_certificate",
				Ref:         "/etc/ssl/private/web-leaf.pem",
				Provenance:  "filesystem:/etc/ssl/private/web-leaf.pem",
				Fingerprint: "sha256:agent-web-leaf",
				RiskScore:   35,
				Metadata:    map[string]string{"key_store": "filesystem", "host": "edge-1"},
			},
			{
				Kind:       "secret",
				Ref:        "k8s://apps/web/tls",
				Provenance: "k8s-secret:apps/web/tls",
				RiskScore:  50,
				Metadata:   map[string]string{"namespace": "apps", "name": "web-tls"},
			},
		},
	})
	if err != nil {
		t.Fatalf("report inventory over mTLS channel: %v", err)
	}
	if inv.TenantID != h.tenant {
		t.Fatalf("inventory tenant = %q, want certificate tenant %q", inv.TenantID, h.tenant)
	}
	if inv.RunID == "" || inv.Recorded != 2 || inv.Rejected != 0 {
		t.Fatalf("inventory response = %+v, want two recorded findings and a run id", inv)
	}

	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "graph:read")
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+inv.RunID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list agent discovery findings: status %d body %s", status, body)
	}
	var findings struct {
		Items []struct {
			Kind        string            `json:"kind"`
			Ref         string            `json:"ref"`
			Provenance  string            `json:"provenance"`
			Fingerprint string            `json:"fingerprint"`
			Metadata    map[string]string `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode agent discovery findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 2 {
		t.Fatalf("agent discovery findings count = %d body %s, want 2", len(findings.Items), body)
	}
	byRef := map[string]struct {
		Kind        string
		Provenance  string
		Fingerprint string
		Metadata    map[string]string
	}{}
	for _, f := range findings.Items {
		byRef[f.Ref] = struct {
			Kind        string
			Provenance  string
			Fingerprint string
			Metadata    map[string]string
		}{f.Kind, f.Provenance, f.Fingerprint, f.Metadata}
	}
	if got := byRef["/etc/ssl/private/web-leaf.pem"]; got.Kind != "x509_certificate" || got.Fingerprint != "sha256:agent-web-leaf" || got.Metadata["host"] != "edge-1" {
		t.Fatalf("filesystem cert finding not recorded as metadata-only inventory: %+v", got)
	}
	if got := byRef["k8s://apps/web/tls"]; got.Kind != "secret" || got.Provenance != "k8s-secret:apps/web/tls" || got.Metadata["name"] != "web-tls" {
		t.Fatalf("kubernetes secret finding not recorded as metadata-only inventory: %+v", got)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/graph", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get graph: status %d body %s", status, body)
	}
	var graphResp struct {
		Nodes []struct {
			ID    string            `json:"id"`
			Kind  string            `json:"kind"`
			Name  string            `json:"name"`
			Attrs map[string]string `json:"attrs"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(body, &graphResp); err != nil {
		t.Fatalf("decode graph: %v (%s)", err, body)
	}
	var foundCert, foundSecret bool
	for _, n := range graphResp.Nodes {
		if n.Kind != "credential" {
			continue
		}
		switch n.Attrs["discovery_ref"] {
		case "/etc/ssl/private/web-leaf.pem":
			foundCert = n.Attrs["credential_kind"] == "x509_certificate" && n.Attrs["provenance"] == "filesystem:/etc/ssl/private/web-leaf.pem"
		case "k8s://apps/web/tls":
			foundSecret = n.Attrs["credential_kind"] == "secret" && n.Attrs["provenance"] == "k8s-secret:apps/web/tls"
		}
	}
	if !foundCert || !foundSecret {
		t.Fatalf("agent inventory findings did not appear in credential graph: cert=%v secret=%v nodes=%+v", foundCert, foundSecret, graphResp.Nodes)
	}

	for _, eventType := range []string{
		"discovery.source.upserted", "discovery.run.queued", "discovery.run.started",
		"discovery.finding.recorded", "discovery.run.completed",
	} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event; agent inventory ingest is not event-sourced", eventType)
		}
	}
}

// TestAUD64ServedAgentDependencyFeedsCryptoReadiness closes the fixture gap:
// CONNECTS_TO must arrive through the real tenant-bound agent RPC and immutable
// discovery events, not by calling Graph.AddEdge in a unit test.
func TestAUD64ServedAgentDependencyFeedsCryptoReadiness(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ctx := context.Background()
	projector := projections.New(h.store)
	base := time.Date(2026, time.August, 13, 12, 40, 0, 0, time.UTC)
	apply := func(sequence uint64, eventType string, payload any) {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := projector.Apply(ctx, events.Event{
			ID: fmt.Sprintf("66400000-0000-4000-8000-%012d", sequence), Type: eventType,
			TenantID: h.tenant, Sequence: sequence, Time: base.Add(time.Duration(sequence) * time.Second), Data: data, // #nosec G115 -- fixture sequences are single-digit seconds (CWE-190).
		}); err != nil {
			t.Fatalf("apply %s: %v", eventType, err)
		}
	}
	const (
		paymentsOwner = "66400000-0000-4000-8000-000000000001"
		checkoutOwner = "66400000-0000-4000-8000-000000000002"
		identityID    = "66400000-0000-4000-8000-000000000003"
		targetID      = "66400000-0000-4000-8000-000000000004"
		assetID       = "66400000-0000-4000-8000-000000000005"
	)
	apply(1, projections.EventOwnerCreated, projections.OwnerCreated{ID: paymentsOwner, Kind: "service", Name: "payments-team"})
	apply(2, projections.EventOwnerCreated, projections.OwnerCreated{ID: checkoutOwner, Kind: "service", Name: "checkout-service"})
	apply(3, projections.EventDeploymentTargetUpserted, projections.DeploymentTargetUpserted{
		ID: targetID, Name: "lb-edge", Connector: "f5", Config: json.RawMessage(`{"address_ref":"lb-edge"}`),
	})
	apply(4, projections.EventIdentityCreated, projections.IdentityCreated{
		ID: identityID, Kind: "x509_certificate", Name: "lb-tls", OwnerID: paymentsOwner,
		Attributes: json.RawMessage(`{"deployment_target":"lb-edge"}`),
	})
	apply(5, projections.EventCBOMAssetObserved, projections.CBOMAssetObserved{
		ID: assetID, Kind: "public-key", Location: "lb-edge", Algorithm: "RSA", KeyBits: 1024,
		Strength: "weak", QuantumVulnerable: true, OutOfPolicy: true,
	})
	// N0156: the agent's report counts as observed because the checkout
	// workload's owner has a credential deployed on the reporting host.
	apply(6, projections.EventIdentityCreated, projections.IdentityCreated{
		ID: "66400000-0000-4000-8000-000000000006", Kind: "x509_certificate", Name: "checkout-tls", OwnerID: checkoutOwner,
		Attributes: json.RawMessage(`{"deployment_target":"aud64-relay"}`),
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	channelCtx, cancelChannel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(channelCtx, ln) }()
	t.Cleanup(func() { cancelChannel(); <-done })
	a := enrollAgent(t, h, "aud64-relay", "agent.trstctl.local")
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
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request := &transport.InventoryRequest{
		SourceKind: agentServiceDependencyFindingKind,
		Findings: []transport.InventoryFinding{{
			Kind: agentServiceDependencyFindingKind, Ref: "lb-edge", Provenance: "relay:aud64-relay:lb-edge",
			Metadata: map[string]string{"workload": "checkout-service", "target": "lb-edge", "protocol": "https"},
		}},
	}
	if _, err := client.ReportInventory(callCtx, request); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("inventory before first heartbeat = %v, want actionable precondition", err)
	}
	if h.hasEvent(t, projections.EventDiscoverySourceUpserted) {
		t.Fatal("unregistered inventory appended a discovery event before agent admission")
	}
	registerInventoryAgent(t, client)
	report, err := client.ReportInventory(callCtx, request)
	if err != nil {
		t.Fatalf("report service dependency over mTLS: %v", err)
	}
	if report.TenantID != h.tenant || report.Recorded != 1 || report.Rejected != 0 || report.RunID == "" {
		t.Fatalf("dependency report = %+v", report)
	}
	run, err := h.store.GetDiscoveryRun(ctx, h.tenant, report.RunID)
	if err != nil || run.ExecutedByAgentID != agentRowID(h.tenant, "aud64-relay") {
		t.Fatalf("completed dependency run lost authenticated agent binding: run=%+v err=%v", run, err)
	}
	findings, err := h.store.ListDiscoveryFindingsPage(ctx, h.tenant, report.RunID, store.ZeroUUID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("persisted dependency findings = %d, want 1", len(findings))
	}
	var persistedMetadata map[string]string
	if err := json.Unmarshal(findings[0].Metadata, &persistedMetadata); err != nil {
		t.Fatal(err)
	}
	if persistedMetadata["host"] != "aud64-relay" {
		t.Fatalf("persisted observing host = %q, want verified mTLS peer aud64-relay", persistedMetadata["host"])
	}
	if persistedMetadata["agent_id"] != agentRowID(h.tenant, "aud64-relay") {
		t.Fatalf("persisted agent ID = %q, want verified mTLS peer ID", persistedMetadata["agent_id"])
	}

	tok := seedScopedToken(t, h.store, h.tenant, "graph:read")
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/graph/crypto-readiness", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("served readiness = %d body=%s", status, body)
	}
	var response struct {
		Items []graph.CryptoReadinessRow `json:"items"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Items) != 1 {
		t.Fatalf("readiness rows = %d body=%s", len(response.Items), body)
	}
	row := response.Items[0]
	dependents := map[string]bool{}
	for _, dependent := range row.Dependents {
		dependents[dependent.Node.ID] = true
	}
	if !dependents["id:"+identityID] || !dependents["wl:"+checkoutOwner] {
		t.Fatalf("served dependents = %v, want owned credential and observed checkout workload", dependents)
	}
	owners := strings.Join(row.Owners, ",")
	if !strings.Contains(owners, "payments-team") || !strings.Contains(owners, "checkout-service") {
		t.Fatalf("served owners = %v", row.Owners)
	}
}

// TestServedAgentEndpointDiscoveryCAPDISC02EndToEnd is the COMPETE-017 acceptance
// proof: an enrolled endpoint agent reports metadata-only inventory over the served
// mTLS channel, the REST API advertises that endpoint-discovery route, and the
// resulting finding is visible through Discovery and the credential graph.
func TestServedAgentEndpointDiscoveryCAPDISC02EndToEnd(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	if !h.srv.AgentChannelServed() {
		t.Fatal("agent channel is not served - wire-in failed")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	t.Cleanup(chCancel)
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })

	a := enrollAgentWithRoles(t, h, "edge-agent-cap-disc-02", "agent.trstctl.local", []string{"network"})
	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hb, err := a.Heartbeat(ctx, channelClientAdapter{client}, map[string]int64{"certs": 1})
	if err != nil {
		t.Fatalf("heartbeat CAP-DISC-02 endpoint agent: %v", err)
	}
	if hb.TenantID != h.tenant {
		t.Fatalf("heartbeat tenant = %q, want %s", hb.TenantID, h.tenant)
	}
	forwardedAt := time.Date(2026, 8, 12, 13, 58, 0, 0, time.UTC)
	failoverAt := time.Date(2026, 8, 12, 13, 57, 0, 0, time.UTC)
	if _, err := client.Heartbeat(ctx, &transport.HeartbeatRequest{
		AgentID: "edge-agent-cap-disc-02", Version: "relay-test", Status: "active",
		EnrollmentProxy: &transport.EnrollmentProxyReport{
			Serving: true, Segment: "plant-7", PublicURL: "https://enrol.plant-7.example",
			HealthyUpstreams: 1, UnhealthyUpstreams: 1, UpstreamFailures: 2,
			ForwardedRequests: 41, RefusedRequests: 3,
			LastForwardedAt: &forwardedAt, LastFailoverAt: &failoverAt,
		},
	}); err != nil {
		t.Fatalf("heartbeat enrollment relay topology: %v", err)
	}
	inv, err := client.ReportInventory(ctx, &transport.InventoryRequest{
		SourceKind: agentdiscovery.SourceFilesystem,
		Findings: []transport.InventoryFinding{{
			Kind:        "x509_certificate",
			Ref:         "/etc/ssl/certs/cap-disc-02.pem",
			Provenance:  "filesystem:/etc/ssl/certs/cap-disc-02.pem",
			Fingerprint: "sha256:cap-disc-02",
			RiskScore:   25,
			Metadata:    map[string]string{"host": "edge-cap-disc-02", "private_key_present": "false"},
		}},
	})
	if err != nil {
		t.Fatalf("report CAP-DISC-02 endpoint inventory: %v", err)
	}
	if inv.TenantID != h.tenant || inv.Recorded != 1 || inv.Rejected != 0 || inv.RunID == "" {
		t.Fatalf("CAP-DISC-02 inventory response = %+v, want one recorded endpoint finding for tenant %s", inv, h.tenant)
	}

	tok := seedScopedToken(t, h.store, h.tenant, "agents:read", "discovery:read", "graph:read")
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/agents", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list agents after endpoint inventory: status %d body %s", status, body)
	}
	var agents struct {
		Agents []struct {
			Name                string `json:"name"`
			InventoryReportPath string `json:"inventory_report_path"`
			EnrollmentProxy     struct {
				State              string `json:"state"`
				Segment            string `json:"segment"`
				PublicURL          string `json:"public_url"`
				LastForwardedAt    string `json:"last_forwarded_at"`
				LastFailoverAt     string `json:"last_failover_at"`
				HealthyUpstreams   int    `json:"healthy_upstreams"`
				UnhealthyUpstreams int    `json:"unhealthy_upstreams"`
				UnknownUpstreams   int    `json:"unknown_upstreams"`
				UpstreamFailures   int64  `json:"upstream_failures"`
				ForwardedRequests  int64  `json:"forwarded_requests"`
				RefusedRequests    int64  `json:"refused_requests"`
			} `json:"enrollment_proxy"`
			DiscoveryCapabilities []struct {
				SourceKind      string `json:"source_kind"`
				ReportedOver    string `json:"reported_over"`
				MetadataOnly    bool   `json:"metadata_only"`
				PrivateKeyBytes bool   `json:"private_key_bytes"`
			} `json:"discovery_capabilities"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(body, &agents); err != nil {
		t.Fatalf("decode agents: %v (%s)", err, body)
	}
	if len(agents.Agents) != 1 || agents.Agents[0].Name != "edge-agent-cap-disc-02" {
		t.Fatalf("agent list did not include enrolled CAP-DISC-02 endpoint: %+v", agents.Agents)
	}
	if agents.Agents[0].InventoryReportPath != "agent.mtls.ReportInventory" {
		t.Fatalf("agent inventory report path = %q, want served mTLS report path", agents.Agents[0].InventoryReportPath)
	}
	proxy := agents.Agents[0].EnrollmentProxy
	if proxy.State != "degraded" || proxy.Segment != "plant-7" || proxy.PublicURL != "https://enrol.plant-7.example" ||
		proxy.HealthyUpstreams != 1 || proxy.UnhealthyUpstreams != 1 || proxy.UpstreamFailures != 2 ||
		proxy.ForwardedRequests != 41 || proxy.RefusedRequests != 3 || proxy.LastForwardedAt == "" || proxy.LastFailoverAt == "" {
		t.Fatalf("served authenticated relay topology = %+v, want exact durable heartbeat evidence", proxy)
	}
	caps := map[string]struct {
		reportedOver    string
		metadataOnly    bool
		privateKeyBytes bool
	}{}
	for _, cap := range agents.Agents[0].DiscoveryCapabilities {
		caps[cap.SourceKind] = struct {
			reportedOver    string
			metadataOnly    bool
			privateKeyBytes bool
		}{cap.ReportedOver, cap.MetadataOnly, cap.PrivateKeyBytes}
	}
	// Advertised capability is what the agent binary can collect, not the full
	// set of kinds the collector boundary declares. This list used to name all
	// seven, including three with no enumerator in the binary, which is how an
	// operator concluded their Windows estate was being inventoried
	// (truth-integrity 1). It is derived from the same source the API advertises
	// from, so the two cannot drift.
	shipped := agentdiscovery.ShippedSourceKinds()
	if len(caps) != len(shipped) {
		t.Fatalf("agent API advertises %d source kinds, want the %d the agent binary ships: %+v",
			len(caps), len(shipped), agents.Agents[0].DiscoveryCapabilities)
	}
	for _, want := range shipped {
		got, ok := caps[want.Kind]
		if !ok {
			t.Fatalf("agent API missing shipped source kind %s in %+v", want.Kind, agents.Agents[0].DiscoveryCapabilities)
		}
		if got.reportedOver != "agent.mtls.ReportInventory" || !got.metadataOnly || got.privateKeyBytes {
			t.Fatalf("unsafe CAP-DISC-02 source capability %s: %+v", want.Kind, got)
		}
	}
	for _, unshipped := range agentdiscovery.UnshippedSourceKinds() {
		if _, ok := caps[unshipped]; ok {
			t.Fatalf("agent API advertises %q, which the agent binary builds no enumerator for", unshipped)
		}
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+inv.RunID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list CAP-DISC-02 findings: status %d body %s", status, body)
	}
	var findings struct {
		Items []struct {
			Kind        string            `json:"kind"`
			Ref         string            `json:"ref"`
			Provenance  string            `json:"provenance"`
			Fingerprint string            `json:"fingerprint"`
			Metadata    map[string]string `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode CAP-DISC-02 findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 1 {
		t.Fatalf("CAP-DISC-02 finding count = %d body %s, want 1", len(findings.Items), body)
	}
	got := findings.Items[0]
	if got.Kind != "x509_certificate" || got.Ref != "/etc/ssl/certs/cap-disc-02.pem" || got.Fingerprint != "sha256:cap-disc-02" {
		t.Fatalf("CAP-DISC-02 finding identity mismatch: %+v", got)
	}
	if got.Metadata["private_key_present"] != "false" || strings.Contains(string(body), "PRIVATE KEY") {
		t.Fatalf("CAP-DISC-02 finding exposed private key material or missed key-byte marker: %s", body)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/graph", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get graph after CAP-DISC-02 inventory: status %d body %s", status, body)
	}
	var graphResp struct {
		Nodes []struct {
			Kind  string            `json:"kind"`
			Attrs map[string]string `json:"attrs"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(body, &graphResp); err != nil {
		t.Fatalf("decode graph after CAP-DISC-02 inventory: %v (%s)", err, body)
	}
	foundGraphNode := false
	for _, n := range graphResp.Nodes {
		if n.Kind == "credential" && n.Attrs["discovery_ref"] == "/etc/ssl/certs/cap-disc-02.pem" && n.Attrs["provenance"] == "filesystem:/etc/ssl/certs/cap-disc-02.pem" {
			foundGraphNode = true
			break
		}
	}
	if !foundGraphNode {
		t.Fatalf("CAP-DISC-02 endpoint finding did not appear in graph nodes: %+v", graphResp.Nodes)
	}
	for _, eventType := range []string{
		"discovery.source.upserted", "discovery.run.queued", "discovery.run.started",
		"discovery.finding.recorded", "discovery.run.completed",
	} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s for CAP-DISC-02 endpoint discovery", eventType)
		}
	}
}

// TestServedTrustStoreCollectorsReportOverAgentChannel is the DISC-02 acceptance
// proof: agent-side trust-store collectors enumerate public CA certificates from
// Linux, Java cacerts/JKS, NSS/browser export, and Windows-store fixtures, then reuse
// the served DISC-01 inventory channel so those metadata-only trust anchors land in
// served discovery inventory and the credential graph. Private key material is never
// read or sent.
func TestServedTrustStoreCollectorsReportOverAgentChannel(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	t.Cleanup(chCancel)
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })

	dir := t.TempDir()
	managedCA, err := cryptoca.NewRoot(cryptoca.CASpec{CommonName: "shared-root.test", TTL: time.Hour})
	if err != nil {
		t.Fatalf("create managed CA fixture: %v", err)
	}
	t.Cleanup(managedCA.Destroy)
	// The signing CA must allow one subordinate CA for a valid cross-sign.
	crossSigner, err := cryptoca.NewRoot(cryptoca.CASpec{CommonName: "cross-signer.test", MaxPathLen: 1, TTL: time.Hour})
	if err != nil {
		t.Fatalf("create cross-signing CA fixture: %v", err)
	}
	t.Cleanup(crossSigner.Destroy)
	crossSignedPEM, err := crossSigner.CrossSign(managedCA.CertificateDER())
	if err != nil {
		t.Fatalf("cross-sign managed CA fixture: %v", err)
	}
	certs := map[string][]byte{
		// Different certificate fingerprint, same public CA key: this is exact
		// trust through SPKI rather than a display-name correlation.
		"linux": crossSignedPEM,
		// Same subject in a DIFFERENT store, with a different key: it remains
		// visible as a candidate without entering authoritative H1/H2/H3 counts.
		"java":    trustStoreFixturePEM(t, "shared-root.test"),
		"nss":     trustStoreFixturePEM(t, "nss-profile-root.test"),
		"browser": trustStoreFixturePEM(t, "browser-profile-root.test"),
		"windows": trustStoreFixturePEM(t, "windows-root-store.test"),
	}
	linuxRoot := filepath.Join(dir, "linux", "anchors")
	mustWriteFile(t, filepath.Join(linuxRoot, "corp-root.pem"), certs["linux"])
	managedInfo, err := certinfo.Inspect(managedCA.CertificatePEM())
	if err != nil {
		t.Fatalf("inspect managed trust fixture: %v", err)
	}
	crossInfo, err := certinfo.Inspect(certs["linux"])
	if err != nil {
		t.Fatalf("inspect cross-signed trust fixture: %v", err)
	}
	if crossInfo.SHA256Fingerprint == managedInfo.SHA256Fingerprint || crossInfo.SPKISHA256 != managedInfo.SPKISHA256 {
		t.Fatal("cross-sign fixture does not have different certificate/same SPKI identity")
	}
	managedIssuer, err := h.srv.orch.CreateIssuer(context.Background(), h.tenant, store.Issuer{
		Kind: store.IssuerX509CA, Name: managedInfo.Subject, Chain: []string{string(managedCA.CertificatePEM())}, Internal: true,
	})
	if err != nil {
		t.Fatalf("create managed issuer for exact trust query: %v", err)
	}
	javaStore := filepath.Join(dir, "java", "cacerts")
	javaBlob, err := jks.EncodeTrustStoreDeterministic(map[string][]byte{"corp-java-root": certs["java"]}, "changeit")
	if err != nil {
		t.Fatalf("build java trust-store fixture: %v", err)
	}
	mustWriteFile(t, javaStore, javaBlob)
	nssProfile := filepath.Join(dir, "firefox", "default")
	mustWriteFile(t, filepath.Join(nssProfile, "certs", "corp-nss-root.pem"), certs["nss"])
	browserProfile := filepath.Join(dir, "chromium", "Default")
	mustWriteFile(t, filepath.Join(browserProfile, "trusted-root.der"), firstCertDERFromPEM(t, certs["browser"]))
	winStore := certstore.NewMemory()
	winRef := destination.StoreRef{Location: destination.LocalMachine, Name: "ROOT"}
	if err := winStore.AddCertificate(winRef, "corp-windows-root", certs["windows"]); err != nil {
		t.Fatalf("seed windows trust-store fixture: %v", err)
	}

	sources := []agentdiscovery.Source{
		agentdiscovery.NewOSTrustStoreSource("linux", linuxRoot),
		agentdiscovery.NewJavaTrustStoreSource(javaStore, "changeit"),
		agentdiscovery.NewNSSTrustStoreSource("firefox-default", nssProfile),
		agentdiscovery.NewBrowserTrustStoreSource("chromium", "Default", browserProfile),
		agentdiscovery.NewWindowsTrustStoreSource(winRef.String(), winStore),
	}
	var found []agentdiscovery.Found
	for _, src := range sources {
		got, err := src.Discover(context.Background())
		if err != nil {
			t.Fatalf("discover %s trust store: %v", src.Kind(), err)
		}
		found = append(found, got...)
	}
	if len(found) != len(certs) {
		t.Fatalf("trust-store collectors found %d certs, want %d: %+v", len(found), len(certs), found)
	}

	a := enrollAgent(t, h, "edge-agent-truststores", "agent.trstctl.local")
	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registerInventoryAgent(t, client)
	reported := trustStoreInventoryFindings(found)
	reported[0].Metadata["host"] = "different-host"
	reported[0].Metadata["agent_id"] = "22222222-2222-4222-8222-222222222222"
	inv, err := client.ReportInventory(ctx, &transport.InventoryRequest{
		SourceKind: agentdiscovery.SourceTrustStore,
		Findings:   reported,
	})
	if err != nil {
		t.Fatalf("report trust-store inventory: %v", err)
	}
	if inv.TenantID != h.tenant || inv.Recorded != len(certs) || inv.Rejected != 0 || inv.RunID == "" {
		t.Fatalf("trust-store inventory response = %+v, want tenant %s and %d recorded", inv, h.tenant, len(certs))
	}

	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "graph:read")
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+inv.RunID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list trust-store findings: status %d body %s", status, body)
	}
	var findings struct {
		Items []struct {
			Kind        string            `json:"kind"`
			Ref         string            `json:"ref"`
			Provenance  string            `json:"provenance"`
			Fingerprint string            `json:"fingerprint"`
			Metadata    map[string]string `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode trust-store findings: %v (%s)", err, body)
	}
	if len(findings.Items) != len(certs) {
		t.Fatalf("served trust-store findings count = %d body %s, want %d", len(findings.Items), body, len(certs))
	}
	seenKinds := map[string]bool{}
	for _, f := range findings.Items {
		if f.Kind != agentdiscovery.SourceTrustStore {
			t.Fatalf("legacy trust-store wire finding was not canonicalized: %+v", f)
		}
		if !strings.HasPrefix(f.Provenance, agentdiscovery.SourceTrustStore+":") {
			t.Fatalf("trust-store finding has wrong provenance: %+v", f)
		}
		if f.Fingerprint == "" {
			t.Fatalf("trust-store finding missing fingerprint: %+v", f)
		}
		if f.Metadata["spki_sha256"] == "" {
			t.Fatalf("trust-store finding missing exact public-key identity: %+v", f)
		}
		if f.Metadata["host"] != "edge-agent-truststores" {
			t.Fatalf("trust-store finding host was not derived from verified agent identity: %+v", f)
		}
		if f.Metadata["agent_id"] != agentRowID(h.tenant, "edge-agent-truststores") {
			t.Fatalf("trust-store finding agent ID was not derived from verified agent identity: %+v", f)
		}
		seenKinds[f.Metadata["trust_store_kind"]] = true
		if f.Metadata["private_key_present"] != "false" {
			t.Fatalf("trust-store finding claims private key material: %+v", f)
		}
	}
	for _, want := range []string{"os", "java", "nss", "browser", "windows"} {
		if !seenKinds[want] {
			t.Fatalf("missing %s trust-store finding in served inventory: %+v", want, findings.Items)
		}
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/graph", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get graph after trust-store inventory: status %d body %s", status, body)
	}
	var graphResp struct {
		Nodes []struct {
			Kind  string            `json:"kind"`
			Attrs map[string]string `json:"attrs"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(body, &graphResp); err != nil {
		t.Fatalf("decode graph: %v (%s)", err, body)
	}
	graphTrustAnchors := 0
	for _, n := range graphResp.Nodes {
		if n.Kind == "credential" && n.Attrs["credential_kind"] == "trust-anchor" && strings.HasPrefix(n.Attrs["provenance"], agentdiscovery.SourceTrustStore+":") {
			graphTrustAnchors++
		}
	}
	if graphTrustAnchors != len(certs) {
		t.Fatalf("credential graph has %d trust-store cert nodes, want %d", graphTrustAnchors, len(certs))
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/graph/trust-stores/iss:"+managedIssuer.ID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get exact trust-store correlation: status %d body %s", status, body)
	}
	var trust struct {
		Stores []struct {
			Attrs map[string]string `json:"attrs"`
		} `json:"stores"`
		CandidateStores []struct {
			Attrs map[string]string `json:"attrs"`
		} `json:"candidate_stores"`
		StoreCount          int `json:"store_count"`
		HostCount           int `json:"host_count"`
		CandidateStoreCount int `json:"candidate_store_count"`
		CandidateHostCount  int `json:"candidate_host_count"`
	}
	if err := json.Unmarshal(body, &trust); err != nil {
		t.Fatalf("decode exact trust-store correlation: %v body=%s", err, body)
	}
	if trust.StoreCount != 1 || trust.HostCount != 1 || trust.CandidateStoreCount != 1 || trust.CandidateHostCount != 1 {
		t.Fatalf("exact/candidate trust counts = %+v, want 1 exact and 1 same-subject candidate", trust)
	}
	if trust.Stores[0].Attrs["host"] != "edge-agent-truststores" || trust.CandidateStores[0].Attrs["host"] != "edge-agent-truststores" {
		t.Fatalf("trust-store host identities = %+v, want the one verified reporting agent", trust)
	}
	if trust.Stores[0].Attrs["agent_id"] != agentRowID(h.tenant, "edge-agent-truststores") {
		t.Fatalf("trust-store agent ID = %+v, want the verified reporting agent", trust.Stores[0].Attrs)
	}
}

// TestServedPrivateKeyMaterialDiscoveryReportsMetadataOnly is the DISC-03
// acceptance proof: an agent-side host fixture contains private-key material, the
// agent locates and classifies it without exfiltrating bytes, and the served mTLS
// inventory channel records only public-key-derived identifiers plus metadata.
func TestServedPrivateKeyMaterialDiscoveryReportsMetadataOnly(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	t.Cleanup(chCancel)
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })

	root := t.TempDir()
	keyDER, err := crypto.GeneratePKCS8(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate private-key fixture: %v", err)
	}
	defer secret.Wipe(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer secret.Wipe(keyPEM)
	keyPath := filepath.Join(root, "etc", "ssl", "private", "web-leaf.key")
	mustWriteFileMode(t, keyPath, keyPEM, 0o600)
	mustWriteFileMode(t, filepath.Join(root, "noise.txt"), []byte("not a key\n"), 0o644)

	found, err := agentdiscovery.NewPrivateKeySource(root).Discover(context.Background())
	if err != nil {
		t.Fatalf("discover private-key fixture: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("private-key discovery found %d keys, want 1: %+v", len(found), found)
	}
	if found[0].Location != keyPath || found[0].Algorithm != crypto.ECDSAP256 || found[0].Fingerprint == "" {
		t.Fatalf("private-key metadata was not classified from the fixture key: %+v", found[0])
	}

	a := enrollAgent(t, h, "edge-agent-private-keys", "agent.trstctl.local")
	creds, err := a.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatalf("dial agent channel: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registerInventoryAgent(t, client)
	inv, err := client.ReportInventory(ctx, &transport.InventoryRequest{
		SourceKind: agentdiscovery.SourcePrivateKey,
		Findings:   privateKeyInventoryFindings(found),
	})
	if err != nil {
		t.Fatalf("report private-key inventory: %v", err)
	}
	if inv.TenantID != h.tenant || inv.Recorded != 1 || inv.Rejected != 0 || inv.RunID == "" {
		t.Fatalf("private-key inventory response = %+v, want one recorded finding for tenant %s", inv, h.tenant)
	}

	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "graph:read")
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/discovery/findings?run_id="+inv.RunID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list private-key findings: status %d body %s", status, body)
	}
	if strings.Contains(string(body), "BEGIN PRIVATE KEY") || strings.Contains(string(body), "PRIVATE KEY-----") {
		t.Fatalf("served discovery response exposed private-key bytes:\n%s", body)
	}
	var findings struct {
		Items []struct {
			Kind        string            `json:"kind"`
			Ref         string            `json:"ref"`
			Provenance  string            `json:"provenance"`
			Fingerprint string            `json:"fingerprint"`
			Metadata    map[string]string `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &findings); err != nil {
		t.Fatalf("decode private-key findings: %v (%s)", err, body)
	}
	if len(findings.Items) != 1 {
		t.Fatalf("served private-key findings count = %d body %s, want 1", len(findings.Items), body)
	}
	got := findings.Items[0]
	if got.Kind != "private_key" || got.Ref != keyPath || got.Provenance != agentdiscovery.SourcePrivateKey+":"+keyPath || got.Fingerprint == "" {
		t.Fatalf("served private-key finding has wrong identity metadata: %+v", got)
	}
	if got.Metadata["material_class"] != "private-key" || got.Metadata["key_algorithm"] != string(crypto.ECDSAP256) || got.Metadata["key_bytes_present"] != "false" {
		t.Fatalf("served private-key finding did not prove metadata-only classification: %+v", got.Metadata)
	}
	for k, v := range got.Metadata {
		if strings.Contains(v, "PRIVATE KEY") {
			t.Fatalf("private-key metadata field %s exposed key material: %q", k, v)
		}
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/graph", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get graph after private-key inventory: status %d body %s", status, body)
	}
	var graphResp struct {
		Nodes []struct {
			Kind  string            `json:"kind"`
			Attrs map[string]string `json:"attrs"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(body, &graphResp); err != nil {
		t.Fatalf("decode graph: %v (%s)", err, body)
	}
	foundGraphKey := false
	for _, n := range graphResp.Nodes {
		if n.Kind == "credential" && n.Attrs["credential_kind"] == "private_key" && n.Attrs["discovery_ref"] == keyPath && n.Attrs["fingerprint"] == got.Fingerprint {
			foundGraphKey = true
			break
		}
	}
	if !foundGraphKey {
		t.Fatalf("credential graph did not include metadata-only private-key finding: %+v", graphResp.Nodes)
	}
}

func trustStoreFixturePEM(t *testing.T, commonName string) []byte {
	t.Helper()
	ca, err := mtls.NewCA(commonName)
	if err != nil {
		t.Fatal(err)
	}
	return ca.BundlePEM()
}

func firstCertDERFromPEM(t *testing.T, chain []byte) []byte {
	t.Helper()
	der, err := mtls.FirstCertDER(chain)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	mustWriteFileMode(t, path, data, 0o644)
}

func mustWriteFileMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- fixture tree in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

func trustStoreInventoryFindings(found []agentdiscovery.Found) []transport.InventoryFinding {
	out := make([]transport.InventoryFinding, 0, len(found))
	for _, f := range found {
		meta := map[string]string{
			"subject":             f.Cert.Subject,
			"issuer":              f.Cert.Issuer,
			"serial":              f.Cert.SerialNumber,
			"key_algorithm":       f.Cert.KeyAlgorithm,
			"not_after":           f.Cert.NotAfter.Format(time.RFC3339),
			"spki_sha256":         f.Cert.SPKISHA256,
			"subject_key_id":      f.Cert.SubjectKeyID,
			"private_key_present": "false",
		}
		for k, v := range f.Metadata {
			meta[k] = v
		}
		out = append(out, transport.InventoryFinding{
			// Exercise receiver compatibility with agents deployed before AUD-43.
			Kind:        "x509_certificate",
			Ref:         f.Location,
			Provenance:  f.Source + ":" + f.Location,
			Fingerprint: f.Cert.SHA256Fingerprint,
			RiskScore:   20,
			Metadata:    meta,
		})
	}
	return out
}

func privateKeyInventoryFindings(found []agentdiscovery.PrivateKeyFound) []transport.InventoryFinding {
	out := make([]transport.InventoryFinding, 0, len(found))
	for _, f := range found {
		meta := map[string]string{
			"material_class":        "private-key",
			"key_format":            f.Format,
			"key_algorithm":         string(f.Algorithm),
			"fingerprint_basis":     f.FingerprintBasis,
			"encrypted":             fmt.Sprintf("%t", f.Encrypted),
			"key_bytes_present":     "false",
			"file_mode_restricted":  fmt.Sprintf("%t", f.Restricted),
			"source_classification": f.Source,
		}
		for k, v := range f.Metadata {
			meta[k] = v
		}
		out = append(out, transport.InventoryFinding{
			Kind:        "private_key",
			Ref:         f.Location,
			Provenance:  f.Source + ":" + f.Location,
			Fingerprint: f.Fingerprint,
			RiskScore:   85,
			Metadata:    meta,
		})
	}
	return out
}

// newAgentCSR builds a PKCS#10 CSR for a fresh agent key through the mtls boundary, for
// the idempotent-renewal assertion (a fixed CSR submitted twice).
func newAgentCSR(t *testing.T, cn string) []byte {
	t.Helper()
	id, err := mtls.GenerateAgentKey(cn)
	if err != nil {
		t.Fatal(err)
	}
	der, err := id.CSR()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestServedAgentChannelRejectsUntrustedClient is the WIRE-004 negative: a client whose
// certificate was NOT issued by the agent CA (a different CA), or which presents no
// client certificate, is rejected by the channel's mutual-TLS handshake — the channel
// is fail-closed, not "any cert" or plaintext.
func TestServedAgentChannelRejectsUntrustedClient(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	if !h.srv.AgentChannelServed() {
		t.Fatal("agent channel is not served — wire-in failed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chCtx, chCancel := context.WithCancel(context.Background())
	chDone := make(chan struct{})
	go func() { defer close(chDone); h.srv.serveAgentChannel(chCtx, ln) }()
	t.Cleanup(func() { chCancel(); <-chDone })
	addr := ln.Addr().String()
	const serverName = "agent.trstctl.local"

	heartbeat := func(creds credentials.TransportCredentials) error {
		conn, err := transport.Dial(addr, creds)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_, err = transport.NewAgentClient(conn).Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: "imposter"})
		return err
	}

	// (a) An UNTRUSTED CA's client cert is refused (it does not chain to the agent CA).
	other, err := mtls.NewCA("rogue-ca")
	if err != nil {
		t.Fatal(err)
	}
	rogueCert, err := other.IssueClientCertificate("imposter", mtls.ClientCertTTL)
	if err != nil {
		t.Fatal(err)
	}
	rogueCreds, err := mtls.AgentClientCredentials(mtls.StaticSource(rogueCert), h.srv.AgentCACertPEM(), serverName, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := heartbeat(rogueCreds); err == nil {
		t.Fatal("agent channel accepted a client cert from an untrusted CA (fail-closed mTLS expected)")
	}

	// (b) A client presenting NO certificate is refused.
	noCertCreds, err := mtls.AgentClientCredentials(nil, h.srv.AgentCACertPEM(), serverName, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := heartbeat(noCertCreds); err == nil {
		t.Fatal("agent channel accepted a connection with no client certificate")
	}
}

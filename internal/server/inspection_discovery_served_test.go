// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/store"
)

// From the operator's API: a relay reads a firewall's inspection rules, the
// result names the server of each certificate, and the certificate's page says
// that the firewall holds it too.
func TestServedFirewallInspectionDiscovery(t *testing.T) {
	apiKey := []byte("panos-inspection-read-key")
	firewall := paloaltotest.NewWith(apiKey, paloaltotest.Options{Hostname: "fw-1"})
	t.Cleanup(firewall.Close)
	firewall.OnKeyRead(func(xpath string) { t.Errorf("a private key left the firewall with %s", xpath) })
	issuer, err := certtest.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	chain, key, err := issuer.Server("shop.example.test")
	if err != nil {
		t.Fatal(err)
	}
	c := paloalto.New(firewall.URL(), apiKey)
	t.Cleanup(c.Close)
	if _, err := connector.Run(t.Context(), c, connector.NewHTTPOps(firewall.Client()), connector.NewDeployment("shop", chain, key)); err != nil {
		t.Fatal(err)
	}
	if err := firewall.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: "inbound-web", Destination: []string{"10.20.0.5"},
		Certificates: []string{"shop"}, LogSuccess: true}); err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(chain)
	if err != nil {
		t.Fatal(err)
	}

	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{inspectiondiscovery.Destination},
		func(d *Deps) { d.EnableSecretsAPI = true })
	if _, err := h.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: h.agent, Version: "inspection-test", Status: "active",
		Executors: &transport.ExecutorReport{Version: "inspection-test", Kinds: []transport.ExecutorKind{{Kind: inspectiondiscovery.Destination}}}}); err != nil {
		t.Fatal(err)
	}
	token := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "secrets:read", "secrets:write", "certs:read", "connectors:read")
	if code, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/secrets/store", token, map[string]any{"name": "connectors/fw-1", "value": string(apiKey)}); code != http.StatusCreated {
		t.Fatalf("store the API key: %d %s", code, body)
	}
	// What the inventory saw at the server, and the certificate itself.
	if _, err := h.store.SystemPool().Exec(t.Context(), `INSERT INTO endpoint_verifications
		(tenant_id, endpoint_id, address, vantage, reached, observed_fingerprint, last_checked_at)
		VALUES ($1, 'shop', '10.20.0.5:443', 'relay', true, $2, $3)`, h.tenant, info.SHA256Fingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, string(store.OwnerTeam), "Shop", "shop@example.test")
	if err != nil {
		t.Fatal(err)
	}
	notBefore, notAfter := info.NotBefore, info.NotAfter
	if _, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{OwnerID: &owner.ID, Subject: "CN=shop.example.test",
		SANs: []string{"shop.example.test"}, Fingerprint: info.SHA256Fingerprint, Serial: info.SerialNumber, NotBefore: &notBefore, NotAfter: &notAfter,
		Source: "import"}); err != nil {
		t.Fatal(err)
	}

	source := map[string]any{"name": "fw-1-rules", "kind": inspectiondiscovery.SourceKind, "config": map[string]any{
		"endpoint": firewall.URL(), "api_key_ref": "secret://connectors/fw-1", "relay_agent_id": agentRowID(h.tenant, h.agent)}}
	code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", token, "inspection-source", source)
	if code != http.StatusCreated {
		t.Fatalf("create source: %d %s", code, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	code, body = secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", token, "inspection-run", map[string]any{"source_id": created.ID})
	if code != http.StatusCreated {
		t.Fatalf("start run: %d %s", code, body)
	}
	var run struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatal(err)
	}
	channel := &sshCollectionServedChannel{t: t, h: h}
	if count, err := relay.RunOnce(t.Context(), channel, firewall.Client(), 1, 120); err != nil || count != 1 {
		t.Fatalf("relay ran %d jobs: %v (%+v)", count, err, channel.reports)
	}
	code, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/runs/"+run.ID, token, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"succeeded"`) {
		t.Fatalf("run: %d %s", code, body)
	}
	code, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/findings?run_id="+run.ID, token, nil)
	if code != http.StatusOK {
		t.Fatalf("findings: %d %s", code, body)
	}
	for _, want := range []string{"tls_inspection_certificate", `"rule":"inbound-web"`, `"firewall":"fw-1"`, `"10.20.0.5:443"`,
		`"matched_by":"certificate"`, "certificate_ends_soon", info.SHA256Fingerprint} {
		if !strings.Contains(string(body), want) {
			t.Errorf("findings lack %s: %s", want, body)
		}
	}
	code, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/certificates/by-fingerprint?sha256="+info.SHA256Fingerprint, token, nil)
	if code != http.StatusOK || !strings.Contains(string(body), "firewall fw-1, rule inbound-web") {
		t.Fatalf("certificate does not name the firewall that holds it: %d %s", code, body)
	}

	// A firewall that holds more than one run records: the run ends, says what
	// it cut, and records no more than the limit.
	code, body = secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", token, "inspection-run-wide", map[string]any{"source_id": created.ID})
	if code != http.StatusCreated {
		t.Fatalf("start the second run: %d %s", code, body)
	}
	var eventID string
	var payload []byte
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT idempotency_key, payload FROM outbox WHERE tenant_id=$1 AND destination=$2 ORDER BY id DESC LIMIT 1`,
		h.tenant, inspectiondiscovery.Destination).Scan(&eventID, &payload); err != nil {
		t.Fatal(err)
	}
	command, err := inspectiondiscovery.DecodeCommand(payload)
	if err != nil {
		t.Fatal(err)
	}
	commandDigest, err := command.Digest()
	if err != nil {
		t.Fatal(err)
	}
	wide := inspectiondiscovery.Report{CommandDigest: commandDigest, Serial: "007000000000001"}
	for i := range inspectiondiscovery.MaxRules + 1 {
		wide.Rules = append(wide.Rules, paloalto.InspectionRule{Vsys: "vsys1", Name: fmt.Sprintf("rule-%d", i), Destinations: []string{"10.0.0.0/8"}})
	}
	detail, err := json.Marshal(wide)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.recordInspectionDiscovery(t.Context(), h.tenant, h.agent, eventID, payload, string(detail), wide.EvidenceDigest()); err != nil {
		t.Fatal(err)
	}
	code, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/discovery/runs/"+command.ID, token, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"succeeded_with_warnings"`) || !strings.Contains(string(body), inspectiondiscovery.CutMessage) {
		t.Fatalf("a cut run: %d %s", code, body)
	}
}

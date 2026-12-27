// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/store"
)

// A relay scans the network and finds a certificate at an address. The agent of another host, which
// has no network role, says in its own report that it read that address ("provenance") and saw
// something else there. The report is refused, and the address stays with what the scan read.
func TestServedHostReportCannotSpeakForAnAddress(t *testing.T) {
	site, err := tlsprobe.NewServingTestServer("pay.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	h := newDiscoveryRelayHarness(t, "office")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "certs:read", "identities:read", "access:read", "risk:read")
	call := func(method, path string, body any, want int, out any) string {
		t.Helper()
		status, raw := secretsReq(t, h.servedHarness, method, path, tok, body)
		if status != want {
			t.Fatalf("%s %s: status %d body %s", method, path, status, raw)
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s: %v (%s)", method, path, err, raw)
			}
		}
		return string(raw)
	}
	var source struct {
		ID string `json:"id"`
	}
	call(http.MethodPost, "/api/v1/discovery/sources", map[string]any{"name": "office", "kind": "network",
		"config": map[string]any{"targets": []string{site.Addr}, "allow_loopback": true, "segment": "office"}}, http.StatusCreated, &source)
	call(http.MethodPost, "/api/v1/discovery/runs", map[string]any{"source_id": source.ID}, http.StatusCreated, nil)
	executeNextDiscoveryRelayJob(t, h)

	type certificate struct {
		ID              string `json:"id"`
		Fingerprint     string `json:"fingerprint"`
		LifecycleStatus string `json:"lifecycle_status"`
		Places          []struct {
			Address string `json:"address"`
		} `json:"places"`
	}
	var page struct {
		Items []certificate `json:"items"`
	}
	call(http.MethodGet, "/api/v1/certificates", nil, http.StatusOK, &page)
	if len(page.Items) != 1 {
		t.Fatalf("setup: %d certificates after the scan", len(page.Items))
	}
	found := page.Items[0]
	show := func(when string) certificate {
		t.Helper()
		var c certificate
		call(http.MethodGet, "/api/v1/certificates/"+found.ID, nil, http.StatusOK, &c)
		risks := call(http.MethodGet, "/api/v1/risk/contextual-priorities", nil, http.StatusOK, nil)
		expiring, err := h.store.ListExpiringActiveCertificates(t.Context(), h.tenant, time.Now().AddDate(100, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: the certificate at %s is %s, its page lists %d places, the risk list names the address: %v, the read for expiry warnings has it: %v",
			when, site.Addr, c.LifecycleStatus, len(c.Places), strings.Contains(risks, site.Addr),
			slices.ContainsFunc(expiring, func(e store.Certificate) bool { return e.ID == found.ID }))
		return c
	}
	if c := show("after the relay's scan"); len(c.Places) != 1 || c.LifecycleStatus == "superseded" {
		t.Fatalf("setup: %+v", c)
	}

	intruder := enrollAgentWithRoles(t, h.servedHarness, "web-7", h.serverName, []string{mtls.AgentRoleHost})
	creds, err := intruder.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(h.channelAddr, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	web7 := transport.NewAgentClient(conn)
	if _, err := web7.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: "web-7", Version: "test", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	claim := func(fingerprint string) {
		t.Helper()
		if out, err := web7.ReportInventory(t.Context(), &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{{
			Kind: "x509_certificate", Ref: site.Addr, Provenance: "network-relay:office:" + site.Addr, Fingerprint: fingerprint,
			Metadata: map[string]string{"subject": "CN=nothing to see"}}}}); err != nil || out.Recorded != 1 {
			t.Logf("the report is refused: %+v %v", out, err)
		}
	}
	claim(strings.Repeat("a", 64))
	if c := show("after one report of web-7"); len(c.Places) == 0 {
		t.Errorf("the host web-7 took the address %s off the page of the certificate that is served there", site.Addr)
	}
	claim(found.Fingerprint)
	claim(strings.Repeat("b", 64))
	if c := show("after two more reports of web-7"); c.LifecycleStatus == "superseded" {
		t.Errorf("the host web-7 took a certificate that is still served at %s out of the active inventory, and with it out of the expiry warnings", site.Addr)
	}
}

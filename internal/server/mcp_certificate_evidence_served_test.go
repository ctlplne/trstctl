// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPCertificateHealthAndRevocation(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40 })
	ctx := t.Context()
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "summary-owner", "summary@example.test")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "summary-identity", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{Subject: "CN=summary-private.example.test", Serial: "c1", Fingerprint: crypto.SHA256Hex([]byte("summary-case")), Source: "issued", NotAfter: timePtr(time.Now().Add(-time.Hour))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{IdentityID: &identity.ID, Destination: "connector.deploy", Connector: "apache", Target: "summary-private-destination", Fingerprint: cert.Fingerprint, Status: "verified", IdempotencyKey: "summary-delivery"}); err != nil {
		t.Fatal(err)
	}
	const other = "6c64ffdf-5da7-40e8-8e86-f4e32ba618f1"
	registerServedTenantID(t, h, other, "neighbor")
	tenant := seedScopedToken(t, h.store, h.tenant, "certs:read")
	reader := seedScopedToken(t, h.store, h.tenant, "identities:read")
	neighbor := seedScopedToken(t, h.store, other, "certs:read", "identities:read")
	const report = "rest_get_identity_revocation_report"
	const health = "rest_get_certificate_health"
	call := func(tool, token string, status int) mcpToolResult {
		t.Helper()
		args := map[string]any{}
		if tool == report {
			args["path_params"] = map[string]string{"id": identity.ID}
		}
		got, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, args)
		if got != status {
			t.Fatalf("%s returned HTTP %d, want %d", tool, got, status)
		}
		for _, s := range []string{"summary-private", cert.Fingerprint, "summary@example.test", "keyCompromise"} {
			if s != "" && bytes.Contains(raw, []byte(s)) {
				t.Fatal("unexpected operational detail")
			}
		}
		var out mcpToolResult
		if got == 200 {
			if len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || json.Unmarshal(raw, &out) != nil || out.Tool != tool || out.Sufficient == nil {
				t.Fatal("invalid result")
			}
		} else if bytes.Contains(raw, []byte(cert.ID)) {
			t.Fatal("certificate ID on denied call")
		}
		return out
	}
	require := func(token string, total, active, expired, revoked string) {
		t.Helper()
		res := call(health, token, 200)
		// The counts come first; what Home and the system page show may follow them.
		if len(res.Findings) == 0 || !*res.Sufficient {
			t.Fatal("missing health counts")
		}
		a := res.Findings[0].Attributes
		if a["total"] != total || a["active"] != active || a["expired"] != expired || a["revoked"] != revoked {
			t.Fatal("wrong tenant or lifecycle count")
		}
	}
	require(tenant, "1", "1", "1", "0")
	require(neighbor, "0", "0", "0", "0")
	call(health, reader, 403)
	call(report, tenant, 403)
	call(report, neighbor, 404)
	if res := call(report, reader, 200); len(res.Findings) != 0 {
		t.Fatal("leaf reported revoked before revocation")
	}
	if err := h.srv.orch.RevokeCertificate(ctx, h.tenant, cert.Fingerprint, cert.Serial, "keyCompromise", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	require(tenant, "1", "0", "0", "1")
	result := call(report, reader, 200)
	if len(result.Findings) != 1 || *result.Sufficient {
		t.Fatal("missing leaf or claimed complete evidence")
	}
	a := result.Findings[0].Attributes
	if a["certificate_id"] != cert.ID || a["deployed_material"] != "pending" || a["new_connections"] != "not_observed" || a["existing_sessions"] != "not_observed" {
		t.Fatal("revocation facets conflated")
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing durable receipt")
	}
}

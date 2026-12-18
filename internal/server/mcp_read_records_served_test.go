// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPReadRecordsMatchRESTAccess(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40 })
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "mcp-details", "owner@example.test")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindSecret, Name: "service-secret", OwnerID: owner.ID, Attributes: json.RawMessage(`{"secret":"blocked-material"}`)})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{Subject: "CN=order.example.test", Serial: "01", Fingerprint: crypto.SHA256Hex([]byte("mcp-detail")), Source: "issued"})
	if err != nil {
		t.Fatal(err)
	}
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "requester@example.test", "certs:request")
	opened := openRequest(t, h, writer, "mcp-exact", "order.example.test")
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read", "identities:read")
	const other = "22222222-2222-4222-8222-222222222225"
	registerServedTenantID(t, h, other, "neighbor")
	neighbor := seedScopedToken(t, h.store, other, "certs:read", "identities:read")
	byID := func(id string) map[string]any { return map[string]any{"path_params": map[string]string{"id": id}} }
	cases := []struct {
		tool, ref string
		args      map[string]any
		list      bool
	}{
		{"rest_get_certificate", "certificate:" + cert.ID, byID(cert.ID), false},
		{"rest_get_certificate_by_fingerprint", "certificate:" + cert.ID, map[string]any{"query": map[string]string{"sha256": cert.Fingerprint}}, false},
		{"rest_list_identities", "identity:" + identity.ID, map[string]any{"query": map[string]string{"filter": "service-secret", "kind": "secret"}}, true},
		{"rest_get_identity", "identity:" + identity.ID, byID(identity.ID), false},
		{"rest_list_issuance_requests", "issuance_request:" + opened.ID, map[string]any{"query": map[string]string{"status": "requested"}}, true},
		{"rest_get_issuance_request", "issuance_request:" + opened.ID, byID(opened.ID), false},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			path := "/api/v1/mcp/tools/" + tc.tool
			status, body := aiReq(t, h, http.MethodPost, path, reader, tc.args)
			if status != 200 || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), body)) != 0 || !bytes.Contains(body, []byte(tc.ref)) {
				t.Fatalf("read returned HTTP %d without a valid finding for %s", status, tc.ref)
			}
			for _, s := range []string{"blocked-material", "requester@example.test", "renewing the payments gateway leaf", "full response body is omitted"} {
				if bytes.Contains(body, []byte(s)) {
					t.Fatalf("unexpected metadata for %s", tc.tool)
				}
			}
			status, body = aiReq(t, h, http.MethodPost, path, writer, tc.args)
			if status != 403 || bytes.Contains(body, []byte(tc.ref)) {
				t.Fatalf("unprivileged read: %d", status)
			}
			status, body = aiReq(t, h, http.MethodPost, path, neighbor, tc.args)
			if (tc.list && status != 200) || (!tc.list && status != 404) || bytes.Contains(body, []byte(tc.ref)) {
				t.Fatalf("cross-tenant read: %d", status)
			}
			invalid := map[string]any{}
			for k, v := range tc.args {
				invalid[k] = v
			}
			invalid["query"] = map[string]string{"unsupported": "ignored"}
			if status, _ = aiReq(t, h, http.MethodPost, path, reader, invalid); status != 400 {
				t.Fatalf("ignored unsupported filter: %d", status)
			}
		})
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing durable receipt")
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tc.tool, reader, tc.args)
		if status != 503 || bytes.Contains(body, []byte(tc.ref)) {
			t.Errorf("%s returned a result without audit: HTTP %d", tc.tool, status)
		}
	}
}

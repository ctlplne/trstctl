// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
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

// This public fixture has a long hexadecimal serial. Free-form inventory text
// with the same appearance must still be redacted when the signed bytes do not match.
func TestServedMCPVerifiedCertificateSerial(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 20 })
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
	raw, err := os.ReadFile("../agent/observe/testdata/x1l3r-leaf.pem")
	if err != nil {
		t.Fatal(err)
	}
	der, err := certinfo.LeafDER(raw)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(der)
	if err != nil || len(info.SerialNumber) < 32 {
		t.Fatal("fixture must exercise long serials")
	}
	for _, tc := range []struct {
		name, serial, fingerprint string
		der                       []byte
		public                    bool
	}{
		{"exact", info.SerialNumber, info.SHA256Fingerprint, der, true},
		{"no-bytes", strings.Repeat("a", 40), crypto.SHA256Hex([]byte("absent")), nil, false},
		{"unrelated", strings.Repeat("b", 40), crypto.SHA256Hex([]byte("different")), der, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{Subject: info.Subject, Serial: tc.serial, Fingerprint: tc.fingerprint, CertificateDER: tc.der, Source: "issued"})
			if tc.name == "unrelated" {
				// The store rejects mismatched public bytes before they can reach a read.
				// Assert that rejection and exercise all three reads with the same untrusted
				// metadata as a legacy row without DER. The projection test also supplies
				// mismatched DER directly to the handler's proof collector.
				if !errors.Is(err, store.ErrIdempotencyConflict) {
					t.Fatalf("mismatched certificate bytes were not rejected: %v", err)
				}
				cert, err = h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{Subject: info.Subject, Serial: tc.serial, Fingerprint: tc.fingerprint, Source: "issued"})
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, read := range []struct {
				tool string
				args map[string]any
			}{
				{"rest_list_certificates", map[string]any{"query": map[string]string{"q": cert.ID}}},
				{"rest_get_certificate", map[string]any{"path_params": map[string]string{"id": cert.ID}}},
				{"rest_get_certificate_by_fingerprint", map[string]any{"query": map[string]string{"sha256": cert.Fingerprint}}},
			} {
				status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+read.tool, reader, read.args)
				var result struct {
					Findings []mcpFinding `json:"findings"`
				}
				if status != 200 || json.Unmarshal(body, &result) != nil || len(result.Findings) != 1 || result.Findings[0].Attributes["fingerprint"] != tc.fingerprint {
					t.Fatalf("%s did not return the exact certificate: HTTP %d", read.tool, status)
				}
				if tc.public && result.Findings[0].Attributes["serial"] != tc.serial {
					t.Errorf("%s lost the public certificate serial", read.tool)
				}
				if !tc.public && (bytes.Contains(body, []byte(tc.serial)) || bytes.Contains(body, []byte(info.SerialNumber))) {
					t.Errorf("%s returned an unverified long value", read.tool)
				}
			}
		})
	}
}

// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"strconv"
	"testing"
)

func TestMCPIssuerSelectionReadBoundaries(t *testing.T) {
	const id = "13570305-35ae-4ba9-a4d5-8bf738880228"
	const row = `{"id":"` + id + `","kind":"x509_ca","name":"payments","public_key":"private-public-key","chain":["private-chain"],"internal":true,"tenant_id":"private-tenant","extra":"private-field"}`
	for _, tt := range []struct{ tool, body, attr, value string }{
		{"rest_list_issuers", `{"items":[` + row + `],"next_cursor":"more"}`, "internal", "true"},
		{"rest_get_issuer", row, "kind", "x509_ca"},
		{"rest_list_issuance_request_issuers", `{"items":[{"id":"trstctl-issuing-ca","source":"platform","type":"x509","availability":"available","name":"Internal","endpoint":"private-url"}]}`, "availability", "available"},
		{"rest_list_ca_authorities", `{"items":[{"id":"` + id + `","kind":"root","status":"revoked","common_name":"billing","certificate_pem":"private-pem","signer_handle":"private-handle","horizon":{"expiry_unknown":true,"truncated_leaf_ids":["private-other"]}}]}`, "status", "revoked"},
		{"rest_list_issuer_capabilities", `{"issuers":[{"issuer":"test-pki","validation":"manual","key_handling":"requester_csr","issue":true,"issue_proven":false,"revoke":false,"extra":"private-note"}],"guidance":"private-note"}`, "issue_proven", "false"},
	} {
		t.Run(tt.tool, func(t *testing.T) {
			v, ok := mcpInventoryViews[tt.tool]
			if !ok {
				t.Fatal("MCP returns an HTTP receipt instead of issuer evidence")
			}
			req := mcpCallRequest{}
			if tt.tool == "rest_get_issuer" {
				req.PathParams = map[string]string{"id": id}
			}
			if _, err := v.query(req); err != nil {
				t.Fatal(err)
			}
			got, err := v.result(tt.tool, req, []byte(tt.body))
			if err != nil || len(got.Findings) != 1 || got.Findings[0].Attributes[tt.attr] != tt.value || got.Sufficient == nil {
				t.Fatalf("missing safe issuer result: %v", err)
			}
			raw, err := json.Marshal(got)
			if err != nil || bytes.Contains(raw, []byte("private-")) {
				t.Fatal("unexpected upstream content")
			}
			if tt.tool == "rest_list_issuers" && (*got.Sufficient || !got.Truncated || got.NextCursor != "more") {
				t.Fatal("issuer page reported a complete inventory")
			}
			if tt.tool == "rest_list_issuer_capabilities" && got.Findings[0].Attributes["issue"] != "true" {
				t.Fatal("build support and issuance evidence are different")
			}
			for _, bad := range []string{`{}`, `null`, `{"items":[{}],"issuers":[{}]}`} {
				if _, err := v.result(tt.tool, req, []byte(bad)); err == nil {
					t.Fatal("unusable issuer data accepted")
				}
			}
			for _, bad := range []mcpCallRequest{{Query: map[string]string{"unknown": "value"}}, {PathParams: map[string]string{"owner": "id"}}, {Body: json.RawMessage(`{}`)}, {Subject: "A", PathParams: map[string]string{"id": "B"}}} {
				if _, err := v.query(bad); err == nil {
					t.Fatal("invalid selector accepted")
				}
			}
		})
	}
}

func TestMCPIssuerWholeListBounds(t *testing.T) {
	for _, tool := range []string{"rest_list_ca_authorities", "rest_list_issuance_request_issuers"} {
		for _, size := range []int{0, 200, 201} {
			entries := make([]map[string]string, 0, size)
			for i := range size {
				entries = append(entries, map[string]string{"id": "external-" + strconv.Itoa(i), "kind": "root", "status": "active", "type": "vaultpki", "availability": "available", "source": "external", "name": "unpublished@example.test", "common_name": "unpublished@example.test"})
			}
			b, err := json.Marshal(map[string]any{"items": entries})
			if err != nil {
				t.Fatal(err)
			}
			r, err := mcpInventoryViews[tool].result(tool, mcpCallRequest{}, b)
			if err != nil || len(r.Findings) != min(size, 200) || r.Sufficient == nil || *r.Sufficient != (size <= 200) || r.Truncated != (size > 200) || r.NextCursor != "" {
				t.Fatalf("%s failed at %d rows", tool, size)
			}
			if raw, err := json.Marshal(r); err != nil || bytes.Contains(raw, []byte("unpublished@")) {
				t.Fatal("private contact exposed")
			}
		}
	}
}

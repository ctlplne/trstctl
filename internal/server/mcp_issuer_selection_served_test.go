// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPIssuerSelection(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 60 })
	person := seedScopedToken(t, h.store, h.tenant, "certs:request")
	directory := seedScopedToken(t, h.store, h.tenant, "issuers:read")
	const other = "22222222-2222-4222-8222-222222222227"
	registerServedTenantID(t, h, other, "second")
	foreign := seedScopedToken(t, h.store, other, "issuers:read")
	issuer, err := h.srv.orch.CreateIssuer(t.Context(), h.tenant, store.Issuer{Kind: store.IssuerX509CA, Name: "Billing CA", Chain: []string{string(h.caPEM)}, Internal: true})
	if err != nil {
		t.Fatal(err)
	}
	call := func(actor, tool string, args map[string]any, want int) mcpToolResult {
		t.Helper()
		if args == nil {
			args = map[string]any{}
		}
		status, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, actor, args)
		var page mcpToolResult
		if status != want {
			t.Fatalf("%s HTTP %d, want %d", tool, status, want)
		}
		if want == 200 {
			if json.Unmarshal(raw, &page) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || page.Sufficient == nil || !*page.Sufficient {
				t.Fatalf("%s returned an invalid or incomplete answer", tool)
			}
			for _, s := range []string{"BEGIN CERTIFICATE", "public_key", "signer_handle", "tenant_id", "body is omitted"} {
				if bytes.Contains(raw, []byte(s)) {
					t.Fatalf("unexpected field in %s", tool)
				}
			}
		}
		return page
	}
	const choices = "rest_list_issuance_request_issuers"
	call(person, "rest_list_issuers", nil, 403)
	call(directory, choices, nil, 403)
	call(person, choices, map[string]any{"subject": "not-supported"}, 400)
	call(directory, "rest_list_issuers", map[string]any{"query": map[string]string{"name": "ignored"}}, 400)
	got := call(person, choices, nil, 200)
	if len(got.Findings) == 0 || got.Findings[0].Attributes["source"] != "platform" || got.Findings[0].Attributes["id"] != "trstctl-issuing-ca" {
		t.Fatal("requester cannot identify the built-in choice")
	}
	if len(call(foreign, "rest_list_issuers", nil, 200).Findings) != 0 {
		t.Fatal("cross-tenant issuer")
	}
	args := map[string]any{"path_params": map[string]string{"id": issuer.ID}}
	call(foreign, "rest_get_issuer", args, 404)
	for _, page := range []mcpToolResult{call(directory, "rest_list_issuers", nil, 200), call(directory, "rest_get_issuer", args, 200)} {
		if len(page.Findings) != 1 || page.Findings[0].FindingID != "issuer:"+issuer.ID || page.Findings[0].Attributes["name"] != "Billing CA" {
			t.Fatal("issuer directory and detail must identify the exact entity")
		}
	}
	got = call(directory, "rest_list_issuer_capabilities", nil, 200)
	status, b := aiReq(t, h, http.MethodGet, "/api/v1/issuers/capabilities", directory, nil)
	var matrix struct {
		Issuers []struct {
			Issuer string `json:"issuer"`
		} `json:"issuers"`
	}
	if status != 200 || json.Unmarshal(b, &matrix) != nil || len(matrix.Issuers) == 0 || len(got.Findings) != len(matrix.Issuers) {
		t.Fatal("issuer capabilities incomplete")
	}
	for i, row := range matrix.Issuers {
		if got.Findings[i].Attributes["issuer"] != row.Issuer {
			t.Fatal("issuer capability mismatched")
		}
	}
}

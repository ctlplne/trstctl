// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/mcpserver"
)

func TestServedMCPCRLDistributions(t *testing.T) {
	h, issuer, body := servedPublicBrokerRevocationFixture(t, withAIEnabled(), func(d *Deps) { d.AIRateMax = 20 })
	const tool = "rest_list_crl_distributions"
	const route = "/api/v1/mcp/tools/" + tool
	const other = "93d09a66-a835-4480-9b8f-d1d2c67c2782"
	registerServedTenantID(t, h, other, "CRL neighbor")
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
	neighbor := seedScopedToken(t, h.store, other, "certs:read")
	restricted := seedScopedToken(t, h.store, h.tenant, "identities:read")
	call := func(token string) mcpToolResult {
		t.Helper()
		code, raw := aiReq(t, h, http.MethodPost, route, token, map[string]any{})
		var out mcpToolResult
		if code != http.StatusOK || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || json.Unmarshal(raw, &out) != nil ||
			out.Tool != tool || out.Sufficient == nil || bytes.Contains(raw, []byte(h.tenant)) || bytes.Contains(raw, []byte("/crl/")) {
			t.Fatalf("invalid CRL metadata result, HTTP %d", code)
		}
		return out
	}
	if got := call(reader); len(got.Findings) != 0 || *got.Sufficient {
		t.Fatal("unpublished tenant has no signed list evidence")
	}
	issued := servedBrokerIssue(t, h, issuer, "mcp-crl-leaf", body, http.StatusCreated)
	cert, err := h.store.GetCertificate(t.Context(), h.tenant, issued.CertificateID)
	if err != nil {
		t.Fatal(err)
	}
	check := func(count int) int64 {
		t.Helper()
		code, raw := aiReq(t, h, http.MethodGet, "/api/v1/revocation/crls", reader, nil)
		var lists struct {
			Items []struct {
				CAID    string    `json:"ca_id"`
				Number  int64     `json:"full_number"`
				This    time.Time `json:"this_update"`
				Next    time.Time `json:"next_update"`
				Revoked *int      `json:"revoked_count"`
				Shards  int       `json:"shard_count"`
			} `json:"items"`
		}
		if code != http.StatusOK || json.Unmarshal(raw, &lists) != nil || len(lists.Items) != 1 {
			t.Fatalf("expected one issuer from the native listing, HTTP %d", code)
		}
		row := lists.Items[0]
		code, der := secretsReq(t, h, http.MethodGet, "/crl/"+h.tenant+".crl", "", nil)
		signed, err := crypto.ParseCRL(der, h.srv.agentBroker.caCertDER)
		if code != http.StatusOK || err != nil || signed.Number != row.Number || row.CAID != h.srv.agentBroker.caID ||
			row.Revoked == nil || *row.Revoked != count || len(signed.RevokedSerials) != count || containsSerial(signed.RevokedSerials, cert.Serial) != (count == 1) {
			t.Fatal("issuer, full list number, exact leaf or revoked count differs from the signed CRL")
		}
		// X.509 encodes these timestamps at second resolution. Preserve the
		// complete API values when comparing the two typed representations.
		if !row.This.Truncate(time.Second).Equal(signed.ThisUpdate) || !row.Next.Truncate(time.Second).Equal(signed.NextUpdate) {
			t.Fatal("issuer timestamps differ from the signed CRL")
		}
		got := call(reader)
		if !*got.Sufficient || len(got.Findings) != 1 || got.Findings[0].Kind != "crl_distribution" || got.Findings[0].Confidence != "recorded" {
			t.Fatal("missing recorded full list")
		}
		fields := got.Findings[0].Attributes
		if len(fields) != 6 || fields["ca_id"] != row.CAID || fields["full_number"] != strconv.FormatInt(row.Number, 10) ||
			fields["revoked_count"] != strconv.Itoa(count) || fields["shard_count"] != strconv.Itoa(row.Shards) ||
			fields["this_update"] != row.This.UTC().Format(time.RFC3339Nano) || fields["next_update"] != row.Next.UTC().Format(time.RFC3339Nano) {
			t.Fatal("MCP metadata differs from issuer records")
		}
		return row.Number
	}
	before := check(0)
	code, raw := aiReq(t, h, http.MethodPost, route, restricted, map[string]any{})
	if code != http.StatusForbidden || bytes.Contains(raw, []byte(h.srv.agentBroker.caID)) {
		t.Fatalf("unexpected restricted read, HTTP %d", code)
	}
	if code, _ := aiReq(t, h, http.MethodPost, route, reader, map[string]any{"query": map[string]string{"limit": "1"}}); code != http.StatusBadRequest {
		t.Fatalf("unsupported list selector, HTTP %d", code)
	}
	request := map[string]any{"certificate_ids": []string{issued.CertificateID}, "reason": "cessationOfOperation"}
	code, _ = secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", issuer, "mcp-crl-revoke", request)
	if code != http.StatusOK {
		t.Fatalf("revoking the selected leaf returned HTTP %d", code)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := check(1)
	if after <= before || check(1) != after {
		t.Fatal("publication did not advance once and remain stable on reread")
	}
	if got := call(neighbor); len(got.Findings) != 0 || *got.Sufficient {
		t.Fatal("another tenant's publication is visible")
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing audited MCP read")
	}
}

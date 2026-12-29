// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantnames"
)

func TestServedMCPCBOMInventory(t *testing.T) {
	signer, err := jose.GenerateRSASigningKey(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) {
		d.AuditSigningKey = signer
		d.AIRateMax = 80
		// A shared platform CA needs an operator-owned DNS grant for the enrolling tenant.
		d.TenantDNSNamespaces = tenantnames.Grants{servedTestTenant: {"billing.example.test"}}
	})
	const other = "22222222-2222-4222-8222-222222222227"
	registerServedTenantID(t, h, other, "unrelated")
	foreign := seedScopedToken(t, h.store, other, "risk:read", "discovery:read", "certs:read")
	token := seedScopedToken(t, h.store, h.tenant, "risk:read", "discovery:read", "certs:read")
	restricted := seedScopedToken(t, h.store, h.tenant, "risk:read", "discovery:read")
	risk := seedScopedToken(t, h.store, h.tenant, "risk:read")
	setup := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:write", "certs:issue", "identities:read", "certs:read")
	owner := servedCreateID(t, h, setup, "cbom-operator", "/api/v1/owners", map[string]any{"kind": "workload", "name": "Operator"})
	const name = "billing.example.test"
	id := servedCreateID(t, h, setup, "cbom-workload", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": owner})
	status, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", setup, "cbom-enrollment", map[string]any{"to": "issued", "reason": "test", "subject_csr_pem": string(subjectCSR(t, name))})
	if status != 200 {
		t.Fatalf("issue HTTP %d", status)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	var report struct {
		CertificateKeys struct{ Items []store.CBOMCertificateKey } `json:"certificate_keys"`
	}
	status, body := aiReq(t, h, http.MethodGet, "/api/v1/cbom/assets", token, nil)
	if status != 200 || json.Unmarshal(body, &report) != nil || len(report.CertificateKeys.Items) != 1 {
		t.Fatalf("missing reference certificate, HTTP %d", status)
	}
	leaf := report.CertificateKeys.Items[0]
	type result struct {
		mcpToolResult
		NextCursor string `json:"next_cursor"`
		Truncated  bool   `json:"truncated"`
	}
	const native = "crypto_inventory"
	const tool = "rest_list_cbom_assets"
	listed := func(actor string, want bool) {
		t.Helper()
		status, b := aiReq(t, h, http.MethodGet, "/api/v1/mcp/tools", actor, nil)
		var catalog struct{ Tools []string }
		if status != 200 || json.Unmarshal(b, &catalog) != nil {
			t.Fatalf("list HTTP %d", status)
		}
		for _, name := range []string{native, tool} {
			if slices.Contains(catalog.Tools, name) != want {
				t.Errorf("%s visibility must reflect risk and discovery grants", name)
			}
		}
	}
	listed(risk, false)
	listed(restricted, true)
	call := func(actor, tool string, args map[string]any, want int) result {
		t.Helper()
		status, b := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, actor, args)
		if status != want {
			t.Fatalf("%s HTTP %d, want %d", tool, status, want)
		}
		var out result
		if status == 200 {
			if json.Unmarshal(b, &out) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), b)) != 0 || out.Sufficient == nil {
				t.Fatalf("invalid %s evidence", tool)
			}
		}
		if status != 200 || actor == foreign || actor == restricted {
			if bytes.Contains(b, []byte(leaf.Fingerprint)) || bytes.Contains(b, []byte(leaf.CertificateID)) {
				t.Fatal("certificate data escaped its authorized scope")
			}
		}
		return out
	}
	empty := map[string]any{}
	for _, n := range []string{native, tool} {
		call(risk, n, empty, 403)
		limited := call(restricted, n, empty, 200)
		if *limited.Sufficient || len(limited.Findings) != 0 || !strings.Contains(limited.Text, "certificate") {
			t.Fatal("missing certificate grant must be partial")
		}
		got := call(token, n, empty, 200)
		if !*got.Sufficient || len(got.Findings) != 1 || got.Findings[0].Kind != "certificate_key" || got.Findings[0].Attributes["algorithm"] != leaf.Algorithm || !slices.Contains(got.Findings[0].EvidenceIDs, "certificate:"+leaf.CertificateID) {
			t.Fatal("first certificate missing or counted as a live probe")
		}
		if len(call(foreign, n, empty, 200).Findings) != 0 {
			t.Fatal("other tenant saw the certificate")
		}
		call(token, n, map[string]any{"query": map[string]string{"unknown": "filter"}}, 400)
	}
	if len(call(token, native, map[string]any{"subject": "unmatched"}, 200).Findings) != 0 {
		t.Fatal("subject ignored")
	}
	if len(call(token, native, map[string]any{"subject": leaf.Algorithm}, 200).Findings) != 1 {
		t.Fatal("algorithm selector failed")
	}
	_, err = h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{Subject: "import.example.test", Fingerprint: strings.Repeat("c", 64), Source: "import", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{native, tool} {
		q := map[string]string{"limit": "1"}
		first := call(token, n, map[string]any{"query": q}, 200)
		if *first.Sufficient || first.NextCursor == "" || !first.Truncated || len(first.Findings) != 1 {
			t.Fatal("first page falsely complete")
		}
		q["cursor"] = first.NextCursor
		next := call(token, n, map[string]any{"query": q}, 200)
		if !*next.Sufficient || next.NextCursor != "" || len(next.Findings) != 1 || next.Findings[0].FindingID == first.Findings[0].FindingID {
			t.Fatal("page lost or repeated a certificate")
		}
		for _, f := range []mcpFinding{first.Findings[0], next.Findings[0]} {
			if f.Attributes["evidence"] == "metadata_only" && (f.Attributes["algorithm"] != "" || f.Attributes["key_bits"] != "") {
				t.Fatal("invented key evidence from a fingerprint")
			}
		}
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	call(token, native, empty, 503)
	call(token, tool, empty, 503)
}

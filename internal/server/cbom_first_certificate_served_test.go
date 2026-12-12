// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/store"
)

func TestServedFirstCertificateAppearsInCBOMBeforeEndpointObservation(t *testing.T) {
	signer, err := jose.GenerateRSASigningKey(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.AuditSigningKey = signer })
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue", "risk:read", "discovery:read")
	owner := servedCreateID(t, h, token, "cbom-first-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "Report owner"})
	const name = "first-report.example.test"
	id := servedCreateID(t, h, token, "cbom-first-identity", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": owner})
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, "cbom-first-issue", map[string]any{"to": "issued", "reason": "first certificate", "subject_csr_pem": string(subjectCSR(t, name))})
	if status != http.StatusOK {
		t.Fatalf("issue: %d %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	auditor := seedScopedToken(t, h.store, h.tenant, "audit:read")
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/reports/evidence/lifecycle_evidence", auditor, nil)
	var lifecycle api.EvidenceReport
	if status != http.StatusOK || json.Unmarshal(body, &lifecycle) != nil {
		t.Fatalf("first-certificate lifecycle report: HTTP %d", status)
	}
	counts := make(map[string]int)
	for _, section := range lifecycle.Sections {
		counts[section.Name] = section.Events
	}
	external, reported := counts["recorded from outside trstctl"]
	if counts["issued"] != 1 || !reported || external != 0 {
		t.Fatalf("wrong provenance for first issuance: %v", counts)
	}
	const route = "/api/v1/cbom/assets"
	read := func(token, path string) api.CBOMInventoryResponse {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, path, token, nil)
		var report api.CBOMInventoryResponse
		if status != http.StatusOK || json.Unmarshal(body, &report) != nil {
			t.Fatalf("report: %d %s", status, body)
		}
		return report
	}
	report := read(token, route)
	if len(report.Items) != 0 || report.CertificateKeys == nil || len(report.CertificateKeys.Items) != 1 {
		t.Fatalf("first issue produced scan observations or omitted its certificate key: %+v", report)
	}
	leaf := report.CertificateKeys.Items[0]
	if leaf.Evidence != "verified_leaf" || leaf.Algorithm != "ECDSA" || leaf.KeyBits != 256 || len(leaf.Fingerprint) != 64 || !strings.Contains(leaf.Subject, name) {
		t.Fatalf("public key evidence: %+v", leaf)
	}
	if _, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{Subject: "inventory.example.test", Fingerprint: strings.Repeat("c", 64), Source: "import", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	first := read(token, route+"?limit=1").CertificateKeys
	if len(first.Items) != 1 || first.NextCursor == "" {
		t.Fatalf("first page: %+v", first)
	}
	next := read(token, route+"?limit=1&cursor="+url.QueryEscape(first.NextCursor)).CertificateKeys
	if len(next.Items) != 1 || next.NextCursor != "" || next.Items[0].CertificateID == first.Items[0].CertificateID {
		t.Fatalf("second page: %+v", next)
	}
	for _, key := range []store.CBOMCertificateKey{first.Items[0], next.Items[0]} {
		if key.Fingerprint != leaf.Fingerprint && (key.Evidence != "metadata_only" || key.KeyBits != 0 || key.Algorithm != "") {
			t.Fatalf("fingerprint-only observation claimed a verified key: %+v", key)
		}
	}
	observer := seedScopedToken(t, h.store, h.tenant, "risk:read", "discovery:read")
	if observed := read(observer, route); observed.CertificateKeys != nil {
		t.Fatal("discovery-only observer received certificate inventory")
	}
	const otherTenant = "fa53fb8c-a2a8-493f-89bb-14898d143cdf"
	registerServedTenantID(t, h, otherTenant, "Second report tenant")
	other := seedScopedToken(t, h.store, otherTenant, "certs:read", "risk:read", "discovery:read")
	if independent := read(other, route+"?cursor="+url.QueryEscape(first.NextCursor)); independent.CertificateKeys == nil || len(independent.CertificateKeys.Items) > 0 {
		t.Fatal("second tenant observed the first tenant's key on a cursor read")
	}
	const export = "/api/v1/cbom/export/cyclonedx"
	status, body = secretsReq(t, h, http.MethodGet, export, token, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte("certificate-inventory/"+leaf.CertificateID)) || !bytes.Contains(body, []byte(leaf.Fingerprint)) || bytes.Contains(body, []byte(strings.Repeat("c", 64))) {
		t.Fatalf("signed export omitted the retained key or published unverified material: %d", status)
	}
	status, body = secretsReq(t, h, http.MethodGet, export, observer, nil)
	if status != http.StatusOK || bytes.Contains(body, []byte(leaf.Fingerprint)) {
		t.Fatalf("scope-limited export: %d, disclosed=%t", status, bytes.Contains(body, []byte(leaf.Fingerprint)))
	}
}

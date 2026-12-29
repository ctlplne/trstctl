// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func TestMCPInventoryReadSerialProofScope(t *testing.T) {
	raw, err := os.ReadFile("../agent/observe/testdata/x1l3r-leaf.pem")
	if err != nil {
		t.Fatal(err)
	}
	der, err := certinfo.LeafDER(raw)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(der)
	if err != nil {
		t.Fatal(err)
	}
	cert := store.Certificate{TenantID: "local", ID: "expected", CertificateDER: der, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint}
	for _, tc := range []struct {
		name   string
		change func(*store.Certificate)
	}{
		{"tenant", func(c *store.Certificate) { c.TenantID = "other" }},
		{"fingerprint", func(c *store.Certificate) { c.Fingerprint = strings.Repeat("f", 64) }},
		{"serial", func(c *store.Certificate) { c.Serial = strings.Repeat("b", 40) }},
		{"unrelated", func(c *store.Certificate) {
			c.Serial = strings.Repeat("b", 40)
			c.Fingerprint = strings.Repeat("f", 64)
		}},
		{"malformed", func(c *store.Certificate) {
			c.CertificateDER = []byte("broken")
			c.Fingerprint = crypto.SHA256Hex(c.CertificateDER)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			review := &mcpReview{tenant: "local"}
			row := cert
			tc.change(&row)
			req := review.bind(httptest.NewRequest(http.MethodGet, "/", nil))
			recordMCPPublicSerial(req, row)
			if len(review.publicSerials) != 0 {
				t.Fatal("accepted unverified certificate metadata")
			}
			recordMCPPublicSerial(req, cert)
			if len(review.publicSerials) != 1 {
				t.Fatal("exact public bytes failed verification")
			}
			for _, ref := range []struct{ kind, id, fp string }{{"certificate", "certificate:other", cert.Fingerprint}, {"identity", "certificate:expected", cert.Fingerprint}, {"certificate", "certificate:expected", strings.Repeat("e", 64)}} {
				attrs := map[string]string{"fingerprint": ref.fp, "serial": aimodel.DefaultRedactor(cert.Serial)}
				review.applyPublicSerials([]mcpserver.Finding{{Kind: ref.kind, FindingID: ref.id, Attributes: attrs}})
				if attrs["serial"] == cert.Serial {
					t.Fatal("proof escaped its exact certificate, kind or fingerprint")
				}
			}
		})
	}
}

// A scan keeps the facts of a certificate and usually not the certificate. An operator who asks
// what runs on a server needs its serial number all the same. The text of an import stays
// hidden where it looks like a token.
func TestMCPShowsTheSerialsItsOwnScanRead(t *testing.T) {
	for _, tc := range []struct {
		name, source, serial string
		shown                bool
	}{
		{"scan", "discovery:network", strings.Repeat("7a", 20), true},
		{"scan, serial of 12 bytes", "discovery:network", strings.Repeat("7a", 12), true},
		{"scan, a digit short of whole bytes", "discovery:network", strings.Repeat("7a", 19) + "7", true},
		{"cloud account", "discovery:cloud:aws", strings.Repeat("7a", 16), true},
		{"import", "spreadsheet", strings.Repeat("7a", 20), false},
		{"scan, not a serial", "discovery:network", strings.Repeat("Zq9", 12), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := store.Certificate{TenantID: "local", ID: "found", Source: tc.source, Serial: tc.serial, Fingerprint: strings.Repeat("c", 64)}
			review := &mcpReview{tenant: "local"}
			recordMCPPublicSerial(review.bind(httptest.NewRequest(http.MethodGet, "/", nil)), cert)
			want := store.DisplaySerial(tc.serial)
			f := mcpserver.Finding{Kind: "certificate", FindingID: "certificate:found",
				Attributes: map[string]string{"fingerprint": cert.Fingerprint, "serial": aimodel.DefaultRedactor(want)}}
			if f.Attributes["serial"] == want {
				t.Fatal("the redactor leaves this serial alone; the case proves nothing")
			}
			review.applyPublicSerials([]mcpserver.Finding{f})
			if shown := f.Attributes["serial"] == want; shown != tc.shown {
				t.Fatalf("serial shown = %t (%q); want %t", shown, f.Attributes["serial"], tc.shown)
			}
		})
	}
}

func TestMCPInventoryReadProjections(t *testing.T) {
	const owner = `{"id":"o-1","name":"Orders","kind":"team","email":"blocked-material","escalation_chain":["blocked-material"],"ownership_verified_by":"blocked-material","ownership_source_ref":"blocked-material","ownership_complete":true,"ownership_attested":true,"ownership_current":false,"ownership_attestation_due_at":"2026-11-01T15:00:00Z","expiry_readiness":{"status":"checked","primary_eligible":false,"backup_eligible":true},"expiry_response_access":{"primary":"blocked-material"}}`
	const identity = `{"id":"id-1","kind":"secret","name":"staging","status":"active","owner_id":"o-1","attributes":{"private_key":"blocked-material"}}`
	const leaf = `{"id":"cert-1","status":"revoked","subject":"CN=test","fingerprint":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","certificate_pem":"blocked-material"}`
	const approval = `{"id":"approval-1","identity_id":"id-1","subject":"order.test","owner_id":"o-1","status":"approved","issuance_status":"issuance_failed","issuance_failure_code":"issuer_refusal","created_at":"2026-12-01T00:00:00Z","issuer":{"id":"issuer-1","source":"external"},"requester":"blocked-material","justification":"blocked-material","decision_reason":"blocked-material","vault_audit_reference":"blocked-material","csr_identifiers":{"common_name":"blocked-material"}}`
	for _, tc := range []struct {
		tool, raw, ref string
		attrs          map[string]string
	}{
		{"rest_list_owners", `{"items":[` + owner + `],"next_cursor":"another-page"}`, "owner:o-1", map[string]string{"kind": "team", "name": "Orders", "ownership_current": "false", "ownership_complete": "true", "ownership_attested": "true", "ownership_attestation_due_at": "2026-11-01T15:00:00Z"}},
		{"rest_get_owner", owner, "owner:o-1", map[string]string{"name": "Orders", "expiry_readiness": "checked", "primary_eligible": "false", "backup_eligible": "true"}},
		{"rest_get_certificate", leaf, "certificate:cert-1", map[string]string{"subject": "CN=test", "status": "revoked"}},
		{"rest_get_certificate_by_fingerprint", leaf, "certificate:cert-1", map[string]string{"subject": "CN=test", "fingerprint": strings.Repeat("0123456789abcdef", 4)}},
		{"rest_list_identities", `{"items":[` + identity + `],"next_cursor":"another-page"}`, "identity:id-1", map[string]string{"name": "staging", "kind": "secret"}},
		{"rest_get_identity", identity, "identity:id-1", map[string]string{"name": "staging", "owner_id": "o-1"}},
		{"rest_list_issuance_requests", `{"items":[` + approval + `]}`, "issuance_request:approval-1", map[string]string{"subject": "order.test", "status": "approved", "issuance_status": "issuance_failed", "issuer_id": "issuer-1"}},
		{"rest_get_issuance_request", approval, "issuance_request:approval-1", map[string]string{"identity_id": "id-1", "issuance_failure_code": "issuer_refusal", "owner_id": "o-1"}},
		{"rest_get_identity_issuance_result", `{"identity_id":"id-1","request_key":"blocked-material","state":"issued","certificate":` + leaf + `,"certificate_pem":"blocked-material"}`, "identity:id-1", map[string]string{"state": "issued", "certificate_status": "revoked", "certificate_id": "cert-1"}},
		{"rest_get_identity_issuance_result", `{"identity_id":"id-1","request_key":"blocked-material","state":"failed","issuance_failure_code":"issuer_refusal","delivery":{"status":"failed","attempts":10},"retry":{"allowed":false,"reason":"blocked-material","vault_refusal_sha256":"blocked-material"}}`, "identity:id-1", map[string]string{"state": "failed", "issuance_failure_code": "issuer_refusal", "delivery_status": "failed", "attempts": "10", "retry_allowed": "false"}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			result, err := mcpInventoryResult(tc.tool, []byte(tc.raw))
			if err != nil || len(result.Findings) != 1 || len(result.Citations) == 0 || result.Citations[0] != tc.ref {
				t.Fatalf("missing the requested record or citation: %v", err)
			}
			f := result.Findings[0]
			if len(f.EvidenceIDs) == 0 || f.EvidenceIDs[0] != tc.ref || f.FindingID == "" || f.Kind == "rest_response" {
				t.Fatal("missing source evidence")
			}
			for k, v := range tc.attrs {
				if f.Attributes[k] != v {
					t.Errorf("attribute %s = %q, want %q", k, f.Attributes[k], v)
				}
			}
			if tc.tool == "rest_list_identities" && (!result.Truncated || result.NextCursor != "another-page" || result.Sufficient == nil || *result.Sufficient) {
				t.Fatal("lost continuation or reported an incomplete page as complete")
			}
			encoded, err := json.Marshal(result)
			if err != nil || strings.Contains(string(encoded), "blocked-material") {
				t.Fatal("unsafe metadata projection")
			}
		})
	}
}

func TestMCPOwnerDirectoryPrivacy(t *testing.T) {
	result, err := mcpInventoryResult("rest_get_owner", []byte(`{"id":"o-1","kind":"user","name":"user@example.test","email":"user@example.test","expiry_readiness":{"status":"disabled"}}`))
	if err != nil || len(result.Findings) != 1 {
		t.Fatal("missing owner record")
	}
	f := result.Findings[0]
	if f.Attributes["expiry_readiness"] != "disabled" || f.Attributes["primary_eligible"] != "" || f.Attributes["backup_eligible"] != "" || f.Attributes["name"] != "" {
		t.Fatal("reported untested contacts or exposed a contact address")
	}
}

func TestMCPInventoryReadFailsClosed(t *testing.T) {
	for _, tc := range []struct{ tool, body string }{
		{"rest_get_owner", `{"id":"o-1"}`},
		{"rest_list_owners", `{"items":[null]}`},
		{"rest_list_identities", `{"unrecognized":[]}`},
		{"rest_list_certificates", `{"items":null}`},
		{"rest_get_identity", `{"items":[]}`},
		{"rest_get_certificate", `{}`},
		{"rest_get_issuance_request", `{"id":"a"}`},
		{"rest_list_issuance_requests", `{"items":[{"id":"ok","status":"requested"},null]}`},
		{"rest_get_identity_issuance_result", `{"identity_id":"i","request_key":"k","state":"issued"}`},
		{"rest_get_identity_issuance_result", `{"identity_id":"i","request_key":"k","state":"failed","certificate":{"id":"c"}}`},
		{"rest_unknown", `{"items":[]}`},
	} {
		if _, err := mcpInventoryResult(tc.tool, []byte(tc.body)); err == nil {
			t.Errorf("%s treated malformed data as a valid result", tc.tool)
		}
	}
}

func TestMCPInventoryReadLimitsAndFilters(t *testing.T) {
	for _, tc := range []struct {
		tool string
		req  mcpCallRequest
	}{
		{"rest_list_identities", mcpCallRequest{Subject: "first", Query: map[string]string{"filter": "second"}}},
		{"rest_list_owners", mcpCallRequest{Query: map[string]string{"q": "orders"}}},
		{"rest_list_owners", mcpCallRequest{Query: map[string]string{"limit": "101"}}},
		{"rest_list_issuers", mcpCallRequest{Query: map[string]string{"limit": "1000"}}},
		{"rest_list_identities", mcpCallRequest{Query: map[string]string{"limit": "all"}}},
		{"rest_list_owners", mcpCallRequest{Subject: "orders"}},
		{"rest_get_owner", mcpCallRequest{Subject: "one", PathParams: map[string]string{"id": "two"}}},
		{"rest_get_certificate", mcpCallRequest{Query: map[string]string{"include_public_chain": "true"}}},
		{"rest_get_certificate_by_fingerprint", mcpCallRequest{Subject: "not a query"}},
		{"rest_get_identity", mcpCallRequest{Subject: "one", PathParams: map[string]string{"id": "two"}}},
		{"rest_list_issuance_requests", mcpCallRequest{Query: map[string]string{"filter": "unknown"}}},
		{"rest_get_issuance_request", mcpCallRequest{Body: json.RawMessage(`{"status":"approved"}`)}},
		{"rest_get_identity_issuance_result", mcpCallRequest{PathParams: map[string]string{"unexpected": "x"}}},
	} {
		if _, err := mcpInventoryViews[tc.tool].query(tc.req); err == nil {
			t.Errorf("%s ignored an unsupported or conflicting argument", tc.tool)
		}
	}
	empty, err := mcpInventoryResult("rest_list_identities", []byte(`{"items":[]}`))
	if err != nil || empty.Findings == nil || len(empty.Findings) != 0 || empty.Sufficient == nil || !*empty.Sufficient {
		t.Fatal("an empty page is a valid result")
	}
	row := `{"id":"approval-1","subject":"Bearer example-access-credential","status":"requested"}`
	full, err := mcpInventoryResult("rest_list_issuance_requests", []byte(`{"items":[`+strings.Repeat(row+",", issuanceRequestListLimit-1)+row+`]}`))
	if err != nil || len(full.Findings) != issuanceRequestListLimit || full.Sufficient == nil || *full.Sufficient || !strings.Contains(full.Text, "limit") {
		t.Fatal("a capped queue cannot prove completeness")
	}
	if strings.Contains(full.Findings[0].Attributes["subject"], "example-access-credential") {
		t.Fatal("a secret embedded in a display field reached the model")
	}
	get := func(key string) mcpCallResponse {
		r, err := mcpInventoryResult("rest_get_identity_issuance_result", []byte(`{"identity_id":"i","state":"unavailable","request_key":"`+key+`"}`))
		if err != nil || len(r.Findings) != 1 || r.Sufficient == nil || *r.Sufficient {
			t.Fatal("missing evidence should stay explicit")
		}
		return r
	}
	first := get("request-a").Findings[0].FindingID
	if first != get("request-a").Findings[0].FindingID || first == get("request-b").Findings[0].FindingID {
		t.Fatal("issuance result must identify the exact request")
	}
}

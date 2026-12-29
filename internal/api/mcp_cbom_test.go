// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

func TestMCPCBOMUsageAndScope(t *testing.T) {
	const tool = "rest_list_cbom_assets"
	view, ok := mcpInventoryViews[tool]
	if !ok {
		t.Fatal("CBOM inventory is only a receipt")
	}
	const id = "11111111-1111-4111-8111-111111111111"
	fp := strings.Repeat("b", 64)
	inventory := CBOMInventoryResponse{
		Items: []CBOMAsset{
			{ID: "edge-east", Kind: "tls", Location: "east:443", Library: "Bearer " + strings.Repeat("synthetic-do-not-disclose", 2), CertificateFingerprint: fp, Algorithm: "ECDSA"},
			{ID: "edge-west", Kind: "tls", Location: "west:443", CertificateFingerprint: fp, Algorithm: "ECDSA"},
		},
		CertificateKeys: &CBOMCertificateKeyPage{Items: []store.CBOMCertificateKey{{CertificateID: id, Subject: "unsafe@example.test", Fingerprint: fp, Evidence: "verified_leaf", Algorithm: "ECDSA", KeyBits: 256}}},
	}
	render := func() mcpCallResponse {
		t.Helper()
		b, err := json.Marshal(inventory)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := view.result(tool, mcpCallRequest{}, b)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
	answer := render()
	if answer.Sufficient == nil || !*answer.Sufficient || len(answer.Findings) != 3 {
		t.Fatal("expected two scan observations and one independent certificate record")
	}
	locations := map[string]bool{}
	for _, f := range answer.Findings {
		if !slices.Contains(f.EvidenceIDs, "fingerprint:"+fp) {
			t.Errorf("missing shared fingerprint on %s", f.Kind)
		}
		switch f.Kind {
		case "crypto_asset":
			locations[f.Attributes["location"]] = true
		case "certificate_key":
			// The record says what it stands for; an address in it is masked.
			if f.Attributes["subject"] != "[address]" || f.Attributes["quoted_fields"] != "subject" {
				t.Errorf("the record does not carry its subject: %v", f.Attributes)
			}
			if f.Confidence != "recorded" || f.Source != "certificates" || f.Attributes["key_bits"] != "256" || !slices.Contains(f.EvidenceIDs, "certificate:"+id) {
				t.Fatal("required certificate inventory provenance was lost")
			}
		default:
			t.Errorf("unexpected kind %q", f.Kind)
		}
	}
	if !locations["east:443"] || !locations["west:443"] {
		t.Fatal("usages collapsed by fingerprint")
	}
	encoded, _ := json.Marshal(answer)
	if strings.Contains(string(encoded), "unsafe@example.test") || strings.Contains(string(encoded), "synthetic-do-not-disclose") {
		t.Fatal("private input reached MCP")
	}
	inventory.CertificateKeys = nil
	partial := render()
	if len(partial.Findings) != 2 || partial.Sufficient == nil || *partial.Sufficient || !strings.Contains(partial.Text, "certificate") {
		t.Fatal("missing certificate access was reported as complete")
	}
	for _, q := range []map[string]string{{"ignored": "ECDSA"}, {"limit": "101"}, {"cursor": "bad"}} {
		if _, err := view.query(mcpCallRequest{Query: q}); err == nil {
			t.Errorf("invalid selector accepted: %v", q)
		}
	}
}

func TestMCPCBOMAdditionalPolicy(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	rule := &approvalQueueABAC{denyReasons: map[string]string{}}
	a := New(nil, nil, nil, WithInsecureHeaderResolver(), WithABACDenyOverlay(rule, nil, nil))
	a.store = &store.Store{}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/cbom/assets", nil)
	r.Header.Set("X-Tenant-ID", tenant)
	r.Header.Set("X-Subject", "trial")
	r.Header.Set("X-Roles", "viewer")
	if !a.canReadCBOMCertificates(r, tenant) {
		t.Fatal("missing positive authorization control")
	}
	rule.denyReasons[string(authz.CertsRead)] = "certificate read denied"
	if a.canReadCBOMCertificates(r, tenant) {
		t.Fatal("CBOM must withhold certificate metadata after an attribute-policy denial")
	}
	rule.denyReasons[string(authz.DiscoveryRead)] = "discovery read denied"
	w := httptest.NewRecorder()
	if a.requireRiskInventoryReads(w, r, authz.DiscoveryRead) || w.Code != http.StatusForbidden {
		t.Fatalf("extra discovery denial missing, HTTP %d", w.Code)
	}
}

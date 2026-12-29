// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestMCPCertificateHealthEvidence(t *testing.T) {
	const tool = "rest_get_certificate_health"
	v, ok := mcpInventoryViews[tool]
	if !ok || v.usage == "" {
		t.Fatal("missing health projection")
	}
	for _, req := range []mcpCallRequest{{Subject: "leaf"}, {PathParams: map[string]string{"id": "leaf"}}, {Query: map[string]string{"limit": "1"}}, {Body: json.RawMessage("{}")}} {
		if _, err := v.query(req); err == nil {
			t.Fatal("tenant summary ignored a selector")
		}
	}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	snap := store.CertificateHealthSnapshot{GeneratedAt: now, Summary: store.CertificateHealthSummary{
		Total: 10, Active: 8, Revoked: 1, Superseded: 1, ExpectedEphemeral: 1, Expired: 2, UnknownExpiryCount: 1,
		Expiring7d: 1, Expiring30d: 2, Expiring90d: 3, Expiring180d: 3, Expiring1y: 3, Expiring2y: 3, Expiring3y: 4,
	}}
	sample := toCertificateHealthDashboard(snap)
	sample.InventoryPath = "private-case"
	sample.SourceBreakdown = []certificateSourceHealthResponse{{Source: "private-case"}}
	payload, _ := json.Marshal(sample)
	res, err := v.result(tool, mcpCallRequest{}, payload)
	if err != nil || len(res.Findings) != 1 || res.Sufficient == nil || !*res.Sufficient {
		t.Fatalf("health counts missing: %v", err)
	}
	attrs := res.Findings[0].Attributes
	for k, want := range map[string]string{"health": "critical", "total": "10", "active": "8", "expired": "2", "expiring_7d": "1", "expiring_30d": "2", "expiring_3y": "4", "expected_ephemeral": "1", "unknown_expiry_count": "1", "superseded": "1", "revoked": "1"} {
		if attrs[k] != want {
			t.Errorf("health %s = %s, expected %s", k, attrs[k], want)
		}
	}
	out, _ := json.Marshal(res)
	if bytes.Contains(out, []byte("private-case")) || !strings.Contains(res.Text, "cumulative") {
		t.Fatal("raw detail or misleading totals")
	}
	for _, bad := range []string{"null", "{}", strings.Replace(string(payload), `"active":8`, `"active":-8`, 1),
		strings.Replace(string(payload), `"expired":2`, `"expired":null`, 1),
		strings.Replace(string(payload), `"expiring_7d":1`, `"expiring_7d":3`, 1),
		strings.Replace(string(payload), `"expected_ephemeral":1`, `"expected_ephemeral":3`, 1),
		strings.Replace(string(payload), `"critical"`, `"private-case"`, 1)} {
		if _, err := v.result(tool, mcpCallRequest{}, []byte(bad)); err == nil {
			t.Error("invalid summary accepted")
		}
	}
	empty, _ := json.Marshal(toCertificateHealthDashboard(store.CertificateHealthSnapshot{GeneratedAt: now}))
	if r, err := v.result(tool, mcpCallRequest{}, empty); err != nil || r.Findings[0].Attributes["total"] != "0" {
		t.Fatal("lost explicit zero")
	}
}

func TestMCPIdentityRevocationEvidence(t *testing.T) {
	const tool = "rest_get_identity_revocation_report"
	const id = "60e7ba7e-3390-4e3a-b382-430cca8daa9d"
	const cert = "17c0f319-dab8-4a71-8097-0361fd74c113"
	v, ok := mcpInventoryViews[tool]
	if !ok || v.usage == "" {
		t.Fatal("missing revocation projection")
	}
	req := mcpCallRequest{PathParams: map[string]string{"id": id}}
	if _, err := v.query(req); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []mcpCallRequest{{}, {Subject: "raw"}, {Subject: cert, PathParams: req.PathParams}, {Subject: id, Query: map[string]string{"limit": "1"}}} {
		if _, err := v.query(bad); err == nil {
			t.Fatal("bad revocation selector accepted")
		}
	}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	row := revocationCertificateReport{CertificateID: cert, RevokedAt: &now, Serial: "private-case", Reason: "private-case", CAStatus: revocationFacet{State: "confirmed", Detail: "private-case"}, DeployedMaterial: revocationFacet{State: "pending"}, NewConnections: revocationFacet{State: "failed"}, ExistingSessions: revocationFacet{State: "not_observed"}, Endpoints: []revocationEndpoint{{Vantage: "private-case"}}}
	payload, _ := json.Marshal(revocationReport{IdentityID: id, Certificates: []revocationCertificateReport{row}})
	res, err := v.result(tool, req, payload)
	if err != nil || len(res.Findings) != 1 || res.Sufficient == nil || *res.Sufficient || res.Truncated {
		t.Fatalf("coverage lost: %v", err)
	}
	attrs := res.Findings[0].Attributes
	for k, want := range map[string]string{"certificate_id": cert, "ca_status": "confirmed", "deployed_material": "pending", "new_connections": "failed", "existing_sessions": "not_observed"} {
		if attrs[k] != want {
			t.Errorf("wrong %s", k)
		}
	}
	out, _ := json.Marshal(res)
	if bytes.Contains(out, []byte("private-case")) {
		t.Fatal("revocation detail leaked")
	}
	for _, bad := range []string{`{}`, strings.Replace(string(payload), id, cert, 1), strings.Replace(string(payload), cert, "bad", 1), strings.Replace(string(payload), "pending", "unknown", 1), strings.Replace(string(payload), "revoked_at", "missing", 1)} {
		if _, err := v.result(tool, req, []byte(bad)); err == nil {
			t.Error("invalid report accepted")
		}
	}
	rows := make([]revocationCertificateReport, 100)
	row.ExistingSessions.State = "confirmed"
	for i := range rows {
		row.CertificateID = fmt.Sprintf("17c0f319-dab8-4a71-8097-%012d", i)
		rows[i] = row
	}
	for _, size := range []int{0, 1, 100} {
		body, _ := json.Marshal(revocationReport{IdentityID: id, Certificates: rows[:size]})
		got, err := v.result(tool, mcpCallRequest{Subject: id}, body)
		if err != nil || got.Sufficient == nil || *got.Sufficient == (size == 100) || got.Truncated != (size == 100) || len(got.Findings) != size {
			t.Fatalf("coverage at %d: %v", size, err)
		}
	}
	dup, _ := json.Marshal(revocationReport{IdentityID: id, Certificates: []revocationCertificateReport{row, row}})
	if _, err := v.result(tool, req, dup); err == nil {
		t.Error("duplicate leaf accepted")
	}
}

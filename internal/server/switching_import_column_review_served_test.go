// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

func TestServedImportKeepsUnresolvedMappingsOutOfInventory(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "operator", "*")
	const path = "/api/v1/switching/imports"
	first, second := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	export := "fingerprint_sha256,common_name,owner_email,Owner,Approval Team\n" + first + ",one.example.test,one@example.test,two@example.test,source-only-value\n" + second + ",two.example.test,team@example.test,team@example.test,source-only-value\n"
	input := map[string]any{"name": "Application migration", "export": export, "column_map": map[string]string{"Owner": "owner_email"}}
	code, raw := doBearer(t, h.ts, http.MethodPost, path+"/preview", token, "", input)
	var preview struct {
		Digest string
		Items  []struct {
			Row             int
			Outcome, Reason string
			Columns         []string `json:"unmapped_columns"`
		}
		Counts map[string]int
	}
	if code != http.StatusOK || json.Unmarshal(raw, &preview) != nil || len(preview.Items) != 2 || preview.Counts["unparseable"] != 1 || preview.Counts["mapped_with_gaps"] != 1 || strings.Contains(string(raw), "source-only-value") {
		t.Fatalf("unexpected mapping preview: HTTP %d, counts %v", code, preview.Counts)
	}
	if !strings.Contains(preview.Items[0].Reason, "owner_email") || len(preview.Items[1].Columns) != 1 || preview.Items[1].Columns[0] != "Approval Team" {
		t.Fatal("preview did not identify the conflicting field and the unsupported heading")
	}
	input["preview_digest"] = preview.Digest
	input["export"] = strings.ReplaceAll(export, "two.example.test,team@", "updated.example.test,team@")
	code, _ = doBearer(t, h.ts, http.MethodPost, path, token, "review-changed-name", input)
	if code != http.StatusConflict {
		t.Fatalf("changing the reviewed certificate name returned HTTP %d", code)
	}
	input["export"] = export
	code, _ = doBearer(t, h.ts, http.MethodPost, path, token, "apply-reviewed-export", input)
	if code != http.StatusCreated {
		t.Fatalf("applying exact review: HTTP %d", code)
	}
	applySwitchingImportsPass(t, h, t.Context())
	if _, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, first); !store.IsNotFound(err) {
		t.Fatalf("ambiguous row entered inventory: %v", err)
	}
	item, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, second)
	if err != nil || item.OwnerID == nil || item.Subject != "CN=two.example.test" {
		t.Fatalf("valid row missing reviewed certificate or owner: %v", err)
	}
	owner, err := h.store.GetOwner(t.Context(), h.tenant, *item.OwnerID)
	if err != nil || owner.Email != "team@example.test" {
		t.Fatalf("wrong owner for unambiguous certificate: %v", err)
	}
	owners, err := h.store.ListOwners(t.Context(), h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, created := range owners {
		if created.Email == "one@example.test" || created.Email == "two@example.test" {
			t.Fatal("the ambiguous input created an owner")
		}
	}
}

func TestServedReportHeadingsImportOnlyTheReviewedCertificate(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "report-operator", "certs:write", "certs:read", "owners:write")
	const path = "/api/v1/switching/imports"
	leaf := servedCloudCertPEM(t, "separate-record.example.test")
	info, err := certinfo.Inspect([]byte(leaf))
	if err != nil {
		t.Fatal(err)
	}
	mismatch, good := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	records := [][]string{
		{"Common name", "Serial number", "Seat ID", "Thumbprint (SHA256)", "certificate_pem", "owner_email"},
		{"separate-record.example.test", "12:34", "unmapped-seat", mismatch, leaf, "wrong@example.test"},
		{"observed.example.test", "56:78", "another-seat", good, "", ""},
	}
	var export strings.Builder
	w := csv.NewWriter(&export)
	if err := w.WriteAll(records); err != nil {
		t.Fatal(err)
	}
	request := map[string]any{"name": "Report from previous manager", "export": export.String()}
	code, raw := doBearer(t, h.ts, http.MethodPost, path+"/preview", token, "", request)
	var review struct {
		Digest string
		Items  []struct {
			Outcome, Reason string
			Columns         []string `json:"unmapped_columns"`
		}
	}
	if code != http.StatusOK || json.Unmarshal(raw, &review) != nil || len(review.Items) != 2 || review.Digest == "" {
		t.Fatalf("preview HTTP %d", code)
	}
	if review.Items[0].Outcome != "unparseable" || !strings.Contains(review.Items[0].Reason, "fingerprint") || review.Items[1].Outcome != "mapped_with_gaps" || strings.Join(review.Items[1].Columns, ",") != "Seat ID" {
		t.Fatalf("unexpected review: %+v", review.Items)
	}
	request["preview_digest"] = review.Digest
	code, _ = doBearer(t, h.ts, http.MethodPost, path, token, "apply-report", request)
	if code != http.StatusCreated {
		t.Fatalf("apply HTTP %d", code)
	}
	applySwitchingImportsPass(t, h, t.Context())
	for _, fp := range []string{mismatch, info.SHA256Fingerprint} {
		if _, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, fp); !store.IsNotFound(err) {
			t.Fatalf("row with conflicting identities affected inventory: %v", err)
		}
	}
	item, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, good)
	if err != nil || item.Subject != "CN=observed.example.test" || item.Serial != "5678" || item.OwnerID != nil || item.IssuingExternalCAID != "" {
		t.Fatalf("wrong report facts: subject=%q serial=%q err=%v", item.Subject, item.Serial, err)
	}
	owners, err := h.store.ListOwners(t.Context(), h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range owners {
		if owner.Email == "wrong@example.test" {
			t.Fatal("ambiguous report created an owner")
		}
	}
}

func TestServedADCSReportAppliesOnlyIssuedCertificates(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "adcs-report-operator", "certs:write", "certs:read", "owners:write")
	leaf := servedCloudCertPEM(t, "issued.example.test")
	info, err := certinfo.Inspect([]byte(leaf))
	if err != nil {
		t.Fatal(err)
	}
	revoked := strings.Repeat("b2", 32)
	var report strings.Builder
	writer := csv.NewWriter(&report)
	if err := writer.WriteAll([][]string{
		{"Issued Common Name", "Serial Number", "Request Disposition", "Revocation Date", "Binary Certificate", "Thumbprint (SHA256)", "Certificate Template", "Requester Name"},
		{"issued.example.test", info.SerialNumber, "20 -- Issued", "EMPTY", leaf, "", "WebServer", "EXAMPLE/website"},
		{"retired.example.test", "56:78", "21 -- Revoked", "12/1/2025 9:10 AM", "EMPTY", revoked, "WebServer", "EXAMPLE/website"},
	}); err != nil {
		t.Fatal(err)
	}
	request := map[string]any{"name": "AD CS certificate report", "export": report.String()}
	const path = "/api/v1/switching/imports"
	code, raw := doBearer(t, h.ts, http.MethodPost, path+"/preview", token, "", request)
	var review struct {
		Digest string
		Items  []struct{ Outcome string }
	}
	if code != http.StatusOK || json.Unmarshal(raw, &review) != nil || review.Digest == "" || len(review.Items) != 2 ||
		review.Items[0].Outcome != "mapped_with_gaps" || review.Items[1].Outcome != "withheld" {
		t.Fatalf("wrong AD CS preview: %d %+v", code, review)
	}
	request["preview_digest"] = review.Digest
	code, _ = doBearer(t, h.ts, http.MethodPost, path, token, "adcs-report-apply", request)
	if code != http.StatusCreated {
		t.Fatalf("apply: HTTP %d", code)
	}
	applySwitchingImportsPass(t, h, t.Context())
	cert, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, info.SHA256Fingerprint)
	if err != nil || cert.Subject != "CN=issued.example.test" || !strings.EqualFold(cert.Serial, info.SerialNumber) || cert.OwnerID != nil || cert.IssuingExternalCAID != "" {
		t.Fatalf("issued record has incorrect facts or assigned authority: %v", err)
	}
	if _, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, revoked); !store.IsNotFound(err) {
		t.Fatalf("revoked record entered active inventory: %v", err)
	}
}

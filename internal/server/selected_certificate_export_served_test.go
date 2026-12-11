// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

type portableInventoryFile struct {
	Format       string
	Certificates []struct {
		PEM           string `json:"certificate_pem"`
		Fingerprint   string `json:"fingerprint_sha256"`
		Status        string `json:"certificate_status"`
		InventoryOnly bool   `json:"inventory_only"`
		Owner         string `json:"owner_email"`
		Account       string `json:"source_ca_account"`
		Policy        string `json:"source_policy"`
		Destination   string `json:"source_deployment_target"`
		Approval      bool   `json:"cutover_approval_required"`
	}
	Records []struct {
		ID    string `json:"certificate_id"`
		Route string `json:"renewal_route"`
	}
}

func TestServedSelectedCertificateExportBindsInventoryAndAccess(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "export-owner", "*")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "inventory-reader", "certs:read")
	publicLeaf := servedCloudCertPEM(t, "inventory.example.test")
	info, err := certinfo.Inspect([]byte(publicLeaf))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := json.Marshal([]map[string]string{{"certificate_pem": publicLeaf, "owner_email": "team@example.test", "application": "billing"}})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/switching/imports"
	in := map[string]any{"export": string(rows), "name": "Billing estate"}
	status, body := doBearer(t, h.ts, http.MethodPost, path+"/preview", admin, "", in)
	var review struct {
		Digest string
		Counts map[string]int
	}
	if status != 200 || json.Unmarshal(body, &review) != nil || review.Digest == "" {
		t.Fatalf("import preview: HTTP %d", status)
	}
	in["preview_digest"] = review.Digest
	status, _ = doBearer(t, h.ts, http.MethodPost, path, admin, "create-export-fixture", in)
	if status != 201 {
		t.Fatalf("import: HTTP %d", status)
	}
	applySwitchingImportsPass(t, h, t.Context())
	cert, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, info.SHA256Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/switching/export?certificate_ids="
	for _, token := range []string{admin, reader} {
		status, body = doBearer(t, h.ts, http.MethodGet, base+cert.ID, token, "", nil)
		var file portableInventoryFile
		if status != 200 || json.Unmarshal(body, &file) != nil || len(file.Records) != 1 || len(file.Certificates) != 1 {
			t.Fatalf("export: HTTP %d, rows %d: %.512s", status, len(file.Records), body)
		}
		row := file.Certificates[0]
		exported, err := certinfo.Inspect([]byte(row.PEM))
		if err != nil || exported.SHA256Fingerprint != info.SHA256Fingerprint || row.Fingerprint != info.SHA256Fingerprint || row.Status != "active" || !row.InventoryOnly || file.Records[0].ID != cert.ID {
			t.Fatalf("export lost public leaf, status or inventory-only scope: %v", err)
		}
		if token == reader && (row.Owner != "" || row.Policy != "" || row.Account != "" || row.Destination != "" || file.Records[0].Route != "identity_access_required") {
			t.Fatal("restricted export disclosed a protected renewal setting")
		}
		if token == admin && (row.Owner != "team@example.test" || file.Records[0].Route != "no_exact_identity") {
			t.Fatalf("export lost the imported owner or overstated its route: owner=%q route=%q", row.Owner, file.Records[0].Route)
		}
		input := map[string]string{"name": "Observe exported certificate", "export": string(body)}
		status, body = doBearer(t, h.ts, http.MethodPost, path+"/preview", admin, "", input)
		var check struct {
			Digest string
			Items  []struct {
				Outcome string
				Route   *struct {
					InventoryOnly bool `json:"inventory_only"`
				} `json:"source_route"`
			}
		}
		if status != 200 || json.Unmarshal(body, &check) != nil || len(check.Items) != 1 || check.Items[0].Outcome != "mapped_with_gaps" || check.Items[0].Route == nil || !check.Items[0].Route.InventoryOnly {
			t.Fatalf("observation must stay visible and carry the transfer restriction: HTTP %d", status)
		}
	}
	otherTenant := uuid.NewString()
	registerServedTenantID(t, h, otherTenant, "Second export tenant")
	otherReader := seedScopedToken(t, h.store, otherTenant, "certs:read")
	status, body = doBearer(t, h.ts, http.MethodGet, base+cert.ID, otherReader, "", nil)
	if status != http.StatusNotFound || strings.Contains(string(body), info.SHA256Fingerprint) {
		t.Fatalf("foreign tenant could identify a selected record: HTTP %d", status)
	}
	for _, tc := range []struct {
		ids  string
		want int
	}{{"", 400}, {"bad", 400}, {cert.ID + "," + cert.ID, 400}, {cert.ID + "," + uuid.NewString(), 404}, {strings.Repeat(cert.ID+",", 100) + cert.ID, 400}} {
		status, body = doBearer(t, h.ts, http.MethodGet, base+url.QueryEscape(tc.ids), admin, "", nil)
		if status != tc.want || strings.Contains(string(body), info.SHA256Fingerprint) {
			t.Fatalf("invalid/missing selection returned partial data or wrong status: %d, want %d", status, tc.want)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.ts.URL+base+cert.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+reader)
	req.Header.Set("X-Tenant-ID", h.tenant)
	req.Header.Set("X-Trstctl-Expected-Subject", "export-owner")
	response, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("stale operator downloaded inventory: HTTP %d", response.StatusCode)
	}

	// An old row with a text envelope in its DER column cannot turn that
	// whole envelope into bytes labeled as one public leaf.
	malformed := cert
	malformed.CertificateDER = []byte(publicLeaf + "unrelated trailing data")
	if _, err := h.store.UpsertCertificate(t.Context(), malformed); err != nil {
		t.Fatal(err)
	}
	status, body = doBearer(t, h.ts, http.MethodGet, base+cert.ID, admin, "", nil)
	if status != http.StatusConflict || strings.Contains(string(body), "unrelated trailing data") {
		t.Fatalf("unexpected export of malformed retained bytes: HTTP %d", status)
	}
}

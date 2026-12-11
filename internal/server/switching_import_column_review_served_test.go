// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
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

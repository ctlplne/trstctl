// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestServedInactiveSourceRowsStayOutOfActiveInventory(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "certs:write", "certs:read", "owners:write")
	fp, active := strings.Repeat("a", 64), strings.Repeat("b", 64)
	request := map[string]any{"name": "Former manager snapshot", "export": "fingerprint_sha256,Certificate Status,common_name\n" + fp + ",active,old.example.test\n" + active + ",issued,new.example.test\n" + fp + ",revoked,old.example.test"}
	code, body := secretsReq(t, h, http.MethodPost, "/api/v1/switching/imports/preview", token, request)
	var preview struct {
		Digest string
		Counts map[string]int
	}
	if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || preview.Counts["withheld"] != 2 || preview.Counts["mapped_with_gaps"] != 1 {
		t.Fatalf("source status preview = %d counts=%v", code, preview.Counts)
	}
	request["preview_digest"] = preview.Digest
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/switching/imports", token, "source-status-import", request)
	var imported struct{ ID string }
	if code != http.StatusCreated || json.Unmarshal(body, &imported) != nil || imported.ID == "" {
		t.Fatalf("reviewed source import = %d: %s", code, body)
	}
	applySwitchingImportsPass(t, h, t.Context())
	check := func(t *testing.T) {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/switching/imports/"+imported.ID+"/rows?outcome=withheld", token, nil)
		var rows struct {
			Items []struct {
				Outcome, Reason string
				CertificateID   string `json:"certificate_id"`
			}
		}
		if code != http.StatusOK || json.Unmarshal(body, &rows) != nil || len(rows.Items) != 2 {
			t.Fatalf("held rows = %d: %s", code, body)
		}
		for _, row := range rows.Items {
			if row.Outcome != "withheld" || row.CertificateID != "" || !strings.Contains(row.Reason, "revoked") {
				t.Fatalf("incorrect held row: %+v", row)
			}
		}
		if _, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, fp); !store.IsNotFound(err) {
			t.Fatalf("revoked source certificate entered active inventory: %v", err)
		}
		if cert, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, active); err != nil || cert.Status != "active" {
			t.Fatalf("eligible adjacent certificate status=%q err=%v", cert.Status, err)
		}
	}
	check(t)
	if err := projections.New(h.store).Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	check(t)
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/privacy"
)

func TestServedMCPPrivacyCountsAndAudit(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40 })
	const other = "075509fd-b2db-496b-8f9a-18d0f1f6ac33"
	const subject = "trial-owner@example.test"
	const name = "private-contact-label"
	registerServedTenantID(t, h, other, "other privacy review")
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", name, subject)
	if err != nil {
		t.Fatal(err)
	}
	denied := seedScopedToken(t, h.store, h.tenant, "owners:read")
	for _, tc := range []struct{ tool, grant, kind string }{
		{"rest_preview_privacy_subject_erasure", "privacy:write", "privacy_erasure_preview"},
		{"rest_export_privacy_subject", "privacy:read", "privacy_export_summary"},
	} {
		for _, tenant := range []string{h.tenant, other} {
			token := seedScopedToken(t, h.store, tenant, tc.grant)
			call := func(token string, status int) {
				t.Helper()
				code, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tc.tool, token, map[string]any{"body": map[string]string{"subject": subject}})
				if code != status {
					t.Fatalf("%s wanted %d got %d", tc.tool, status, code)
				}
				for _, excluded := range []string{subject, name, owner.ID, tenant, privacy.SubjectRef(tenant, subject), "request_fingerprint", "normalized_request"} {
					if bytes.Contains(raw, []byte(excluded)) {
						t.Fatal("private record or review input in tool result")
					}
				}
				if status != http.StatusOK {
					return
				}
				var got mcpToolResult
				if json.Unmarshal(raw, &got) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || got.Sufficient == nil || !*got.Sufficient || len(got.Findings) != 1 || got.Findings[0].Kind != tc.kind {
					t.Fatalf("%s did not return a complete count summary", tc.tool)
				}
				row := got.Findings[0].Attributes
				want := "0"
				if tenant == h.tenant {
					want = "1"
				}
				if row["owners"] != want {
					t.Fatal("owner count does not match tenant")
				}
				total := 0
				for _, cat := range []string{"owners", "identities", "certificates", "ssh_keys", "attestations", "tenant_members", "api_tokens", "approvals", "read_models"} {
					n, e := strconv.Atoi(row[cat])
					if e != nil || n < 0 {
						t.Fatalf("missing or invalid count for %s", cat)
					}
					total += n
				}
				if row["total_records"] != strconv.Itoa(total) {
					t.Fatal("total counts a category twice")
				}
				if tc.kind == "privacy_erasure_preview" && (row["effect_free"] != "true" || row["active_legal_holds"] != "0" || row["archive_attestations"] != "0" || row["ready"] != "true") {
					t.Fatal("missing preview boundaries")
				}
			}
			call(token, http.StatusOK)
			if tenant == h.tenant {
				call(denied, http.StatusForbidden)
			}
		}
	}
	disclosures := map[string]int{}
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		switch e.Type {
		case "privacy.subject.erased":
			t.Fatal("a read erased a subject")
		case "privacy.subject.exported":
			if bytes.Contains(e.Data, []byte(subject)) || !bytes.Contains(e.Data, []byte(privacy.SubjectRef(e.TenantID, subject))) {
				t.Fatal("incorrect privacy disclosure binding")
			}
			disclosures[e.TenantID]++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if disclosures[h.tenant] != 1 || disclosures[other] != 1 || !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("expected exactly one disclosure per successful export and a tool audit")
	}
}

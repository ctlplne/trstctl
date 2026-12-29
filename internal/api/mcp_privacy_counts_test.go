// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

func TestMCPPrivacyAggregateOnly(t *testing.T) {
	const tenant = "f8108145-9060-4db5-9b24-ffed82cc3a53"
	const subject = "nobody-at-work@office.test"
	marshal := func(x any) []byte {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ref := privacy.SubjectRef(tenant, subject)
	fingerprint := string(bytes.Repeat([]byte("a"), 64))
	for _, tool := range []string{mcpPrivacyExportTool, mcpPrivacyPreviewTool} {
		t.Run(tool, func(t *testing.T) {
			view := mcpInventoryViews[tool]
			req := mcpCallRequest{callerTenant: tenant, Body: marshal(map[string]any{"subject": subject})}
			if _, err := view.query(req); err != nil {
				t.Fatal(err)
			}
			for _, invalid := range []string{`{}`, `{"subject":" "}`, `{"subject":"user","Subject":"other"}`, `{"subject":"user","unknown":1}`, `{"subject":"user"}{}`} {
				if _, err := view.query(mcpCallRequest{Body: json.RawMessage(invalid)}); err == nil {
					t.Fatal("ambiguous selector accepted")
				}
			}
			fixture := func() (map[string]any, map[string]any) {
				counts := map[string]any{}
				doc := map[string]any{"subject_ref": ref, "counts": counts}
				for _, name := range mcpPrivacyCategories {
					counts[name] = 0
					if tool == mcpPrivacyExportTool {
						doc[name] = []any{}
					}
				}
				counts["owners"] = 1
				counts["read_models"] = 2
				counts["private_table"] = 2
				if tool == mcpPrivacyExportTool {
					doc["tenant_id"] = tenant
					doc["subject"] = subject
					doc["generated_at"] = "2026-12-20T12:00:00Z"
					doc["owners"] = []any{map[string]string{"email": subject}}
					doc["read_models"] = []any{map[string]string{"table": "private_table"}, map[string]string{"table": "private_table"}}
				} else {
					doc["capability"] = "F79"
					doc["operation"] = "erase_subject"
					doc["required_permission"] = "privacy:write"
					doc["ready"] = true
					doc["effect_free"] = true
					doc["request_fingerprint"] = fingerprint
					doc["normalized_request"] = map[string]string{"subject": subject, "reviewed_fingerprint": fingerprint}
					doc["total_records"] = 3
					doc["archive_attestations"] = 2
					doc["active_legal_holds"] = 1
					for _, name := range []string{"blockers", "preview_writes", "preview_external_effects"} {
						doc[name] = []any{}
					}
				}
				return doc, counts
			}
			doc, _ := fixture()
			result, err := view.result(tool, req, marshal(doc))
			if err != nil || len(result.Findings) != 1 || result.Sufficient == nil || !*result.Sufficient || result.Findings[0].Attributes["total_records"] != "3" {
				t.Fatal("double count or missing summary", err)
			}
			for _, bad := range []string{subject, ref, fingerprint, tenant, "private_table", "normalized_request", "reviewed_fingerprint"} {
				if bytes.Contains(marshal(result), []byte(bad)) {
					t.Fatal("private field exposed")
				}
			}
			acceptNone := func(bad map[string]any) {
				t.Helper()
				if _, err := view.result(tool, req, marshal(bad)); err == nil {
					t.Fatal("inconsistent evidence accepted")
				}
			}
			for _, name := range []string{"subject_ref", "counts"} {
				doc, _ := fixture()
				delete(doc, name)
				acceptNone(doc)
			}
			for _, bad := range []any{-1, 1.5, 2, nil, "0"} {
				doc, c := fixture()
				c["owners"] = bad
				acceptNone(doc)
			}
			doc, c := fixture()
			delete(c, "certificates")
			acceptNone(doc)
			doc, c = fixture()
			c["private_table"] = 1
			acceptNone(doc)
			doc, _ = fixture()
			doc["subject_ref"] = privacy.SubjectRef(tenant, "other@example.test")
			acceptNone(doc)
			if tool == mcpPrivacyExportTool {
				for _, field := range []string{"owners", "tenant_id", "subject", "generated_at"} {
					doc, _ := fixture()
					delete(doc, field)
					acceptNone(doc)
				}
				doc, _ = fixture()
				doc["truncated"] = []string{"private_table"}
			} else {
				for k, v := range map[string]any{"ready": false, "effect_free": false, "request_fingerprint": ref, "total_records": 5, "active_legal_holds": 3, "preview_writes": []string{"change"}, "preview_external_effects": nil, "normalized_request": nil} {
					doc, _ := fixture()
					doc[k] = v
					acceptNone(doc)
				}
				doc, c = fixture()
				c["owners"] = store.PrivacyExportRowCap
				doc["total_records"] = store.PrivacyExportRowCap + 2
			}
			result, err = view.result(tool, req, marshal(doc))
			if err != nil || result.Sufficient == nil || *result.Sufficient || !result.Truncated {
				t.Fatal("capped totals presented as complete", err)
			}
		})
	}
}

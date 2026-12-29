// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestMCPDeploymentTargetsKeepScopeAndRollbackEvidence(t *testing.T) {
	const list = "rest_list_connector_targets"
	const get = "rest_get_connector_target"
	const first = "1405ca98-7787-457c-b879-fbbbbb01ca61"
	const second = "e7b75029-ae7a-45ca-b34f-718664c65597"
	const record = `{"id":"` + first + `","name":"private-target","revision_id":"private-generation","config":{"verify_address":"private-address"},"connector":"nginx","enabled":false}`
	const extra = `{"id":"` + second + `","connector":"private-custom","enabled":true}`
	const both = `{"items":[` + record + `,` + extra + `]}`
	const detail = `{"id":"` + first + `","name":"private-target","connector":"nginx","enabled":true,"rollback_readiness":{"ready":false,"model":"host","reason":"private-reason"},"renewal_paused_identities":["` + second + `"]}`
	project := func(name string, req mcpCallRequest, body string) (mcpCallResponse, error) {
		t.Helper()
		v, ok := mcpInventoryViews[name]
		if !ok || v.scoped == nil {
			t.Fatalf("%s must return scoped results", name)
		}
		q, err := v.query(req)
		if err != nil {
			return mcpCallResponse{}, err
		}
		req.Query = q
		result, err := v.result(name, req, []byte(body))
		if err == nil {
			raw, e := json.Marshal(result)
			if e != nil || bytes.Contains(raw, []byte("private-")) {
				t.Fatal("unapproved target metadata in result")
			}
		}
		return result, err
	}
	page, err := project(list, mcpCallRequest{Query: map[string]string{"limit": "1"}}, both)
	if err != nil || page.Sufficient == nil || *page.Sufficient || !page.Truncated || page.NextCursor != encodeCursor(first) || len(page.Findings) != 1 {
		t.Fatal("first target page must carry one result and a continuation")
	}
	f := page.Findings[0]
	if f.Kind != "deployment_target" || f.Attributes["target_id"] != first || f.Attributes["connector"] != "nginx" || f.Attributes["enabled"] != "false" || len(f.Attributes) != 3 {
		t.Fatal("unexpected list result")
	}
	next := mcpCallRequest{Query: map[string]string{"cursor": page.NextCursor}}
	end, err := project(list, next, both)
	if err != nil || end.Sufficient == nil || !*end.Sufficient || end.Truncated || end.NextCursor != "" || len(end.Findings) != 1 || end.Findings[0].Attributes["target_id"] != second || end.Findings[0].Attributes["connector"] != "other" {
		t.Fatal("last page must keep custom family names private")
	}
	if _, err = project(list, next, `{"items":[`+extra+`]}`); err == nil {
		t.Fatal("missing anchor started a different page")
	}
	single := mcpCallRequest{PathParams: map[string]string{"id": first}}
	got, err := project(get, single, detail)
	if err != nil || got.Sufficient == nil || !*got.Sufficient || len(got.Findings) != 1 {
		t.Fatal("missing detail")
	}
	a := got.Findings[0].Attributes
	if len(a) != 6 || a["paused_identities"] != "1" || a["enabled"] != "true" || a["rollback_ready"] != "false" || a["rollback_model"] != "host" {
		t.Fatal("enabled and rollback readiness are independent")
	}
	for _, q := range []map[string]string{{"limit": "0"}, {"limit": "101"}, {"cursor": "bogus"}, {"enabled": "true"}, {"limit": " 1"}} {
		if _, err = project(list, mcpCallRequest{Query: q}, both); err == nil {
			t.Fatal("invalid list selector was ignored")
		}
	}
	for _, bad := range []string{`{}`, `{"items":null}`, `{"items":[` + record + `,` + record + `]}`, `{"items":[{"id":"` + first + `","connector":"nginx"}]}`, `{"items":[],"next_cursor":"unexpected"}`} {
		if _, err = project(list, mcpCallRequest{}, bad); err == nil {
			t.Fatal("malformed list considered complete")
		}
	}
	empty, err := project(list, mcpCallRequest{}, `{"items":[]}`)
	if err != nil || empty.Sufficient == nil || !*empty.Sufficient || len(empty.Findings) != 0 {
		t.Fatal("empty list must be distinct from an error")
	}
	for _, bad := range []string{record, extra, `{"id":"` + first + `","connector":"nginx","enabled":true,"rollback_readiness":{"model":"host"}}`, `{"id":"` + first + `","connector":"nginx","enabled":true,"rollback_readiness":{"model":"none","ready":true}}`} {
		if _, err = project(get, single, bad); err == nil {
			t.Fatal("missing readiness or mismatched target returned as valid")
		}
	}
	if _, err = project(get, mcpCallRequest{Subject: second}, detail); err == nil {
		t.Fatal("substituted target accepted")
	}
}

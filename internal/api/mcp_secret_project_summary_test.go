// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPSecretProjectSummary(t *testing.T) {
	const tool = "rest_get_secret_project"
	const project = "private-case"
	v, ok := mcpInventoryViews[tool]
	if !ok || v.usage == "" {
		t.Fatal("missing project summary")
	}
	req := mcpCallRequest{PathParams: map[string]string{"project": project}}
	if _, err := v.query(req); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []mcpCallRequest{{}, {Subject: "a/b"}, {Subject: "other", PathParams: req.PathParams}, {Subject: project, Query: map[string]string{"limit": "1"}}} {
		if _, err := v.query(bad); err == nil {
			t.Fatal("ambiguous project")
		}
	}
	const record = `{"slug":"private-case","owner":"private-case","created_by":"private-case","members":[{"subject":"private-case"}],"environments":[{"slug":"open-area","restricted":false,"access":"open","secrets":[{"name":"private-case","version":2,"owner_id":"private-case"}]},{"slug":"private-case","restricted":true,"access":"restricted","secrets":[]}]}`
	read := func(raw string, visible, restricted, unknown string, complete, capped bool) {
		t.Helper()
		res, err := v.result(tool, req, []byte(raw))
		if err != nil || len(res.Findings) != 1 || res.Sufficient == nil || *res.Sufficient != complete || res.Truncated != capped {
			t.Fatalf("incorrect project scope: %v", err)
		}
		attrs := res.Findings[0].Attributes
		if attrs["visible_secrets"] != visible || attrs["hidden_environments"] != restricted || attrs["visible_without_owner"] != unknown || attrs["environments"] != "2" {
			t.Fatalf("wrong visible counts: %v", attrs)
		}
		out, _ := json.Marshal(res)
		if bytes.Contains(out, []byte(project)) || bytes.Contains(out, []byte("open-area")) {
			t.Error("named record or actor escaped summary")
		}
	}
	read(record, "1", "1", "0", false, false)
	member := strings.Replace(record, `"access":"restricted"`, `"access":"member"`, 1)
	read(member, "1", "0", "0", true, false)
	const secret = `{"name":"private-case","version":1}`
	capped := strings.Replace(member, `"secrets":[]`, `"secrets":[`+strings.Repeat(secret+",", secretProjectSecretListLimit-1)+secret+"]", 1)
	read(capped, "201", "0", "200", false, true)
	for _, bad := range []string{"null", "{}", strings.Replace(record, project, "another", 1), strings.Replace(record, `"access":"open"`, `"access":"member"`, 1), strings.Replace(record, `"restricted":false,`, "", 1), strings.Replace(record, `"secrets":[]`, `"secrets":[`+secret+"]", 1), strings.Replace(record, `"secrets":[]`, `"secrets":null`, 1), strings.Replace(record, `"slug":"open-area"`, `"slug":"private-case"`, 1), strings.Replace(record, `"version":2`, `"version":0`, 1)} {
		if _, err := v.result(tool, req, []byte(bad)); err == nil {
			t.Error("malformed or unauthorized inventory accepted")
		}
	}
}

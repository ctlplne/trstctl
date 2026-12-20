// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPOperatorSettingProjections(t *testing.T) {
	const owner = "11111111-1111-4111-8111-111111111111"
	const rev = "22222222-2222-4222-8222-222222222222"
	for _, tc := range []struct {
		tool    string
		payload string
		want    map[string]string
	}{
		{"rest_get_expiry_coverage", `{"responder_id":"","revision":""}`, map[string]string{"configured": "false"}},
		{"rest_get_expiry_coverage", `{"responder_id":"","revision":"` + rev + `"}`, map[string]string{"configured": "false", "revision": rev}},
		{"rest_get_expiry_coverage", `{"responder_id":"` + owner + `","revision":"` + rev + `","email":"private@example.test"}`, map[string]string{"configured": "true", "responder_id": owner, "revision": rev}},
		{"rest_get_control_plane_keygen", `{"enabled":false,"decided":true,"control_plane_identities":3,"reason":"private note","evidence":{"endpoint":"private endpoint"}}`, map[string]string{"enabled": "false", "decided": "true", "control_plane_identities": "3"}},
		{"rest_get_single_operator", `{"configured":true,"enabled":true,"available":false,"sole_operator_standing":false,"zero_trust_approval":true,"set_by":"private operator"}`, map[string]string{"enabled": "true", "available": "false", "sole_operator_standing": "false"}},
		{"rest_get_single_operator", `{"configured":false,"enabled":false,"available":true,"sole_operator_standing":false,"zero_trust_approval":false,"secret_change_approval_required":true}`, map[string]string{"secret_change_approval_required": "true"}},
		{"rest_get_tenant_setup_checklist", `{"organization_name":"private org","organization_named":true,"guide_complete":true,"first_workload_certificate":false,"key_backup_confirmed":false,"agent_seen":true,"ca_configured":false,"second_administrator":false,"identity_provider_configured":false,"setup_issuer_id":"private CA"}`, map[string]string{"organization_named": "true", "guide_complete": "true", "first_workload_certificate": "false", "key_backup_confirmed": "false", "second_administrator": "false"}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			view, ok := mcpInventoryViews[tc.tool]
			if !ok {
				t.Fatal("configuration tool returns only a receipt")
			}
			got, err := view.result(tc.tool, mcpCallRequest{}, []byte(tc.payload))
			if err != nil || got.Sufficient == nil || !*got.Sufficient || len(got.Findings) != 1 || len(got.Citations) == 0 {
				t.Fatalf("missing setting or evidence: %v", err)
			}
			for k, v := range tc.want {
				if got.Findings[0].Attributes[k] != v {
					t.Errorf("wrong %s", k)
				}
			}
			data, _ := json.Marshal(got)
			if strings.Contains(string(data), "private") || strings.Contains(string(data), "rest_response") {
				t.Fatal("unreviewed field or receipt in selected response")
			}
			if _, err := view.query(mcpCallRequest{Query: map[string]string{"workspace": "other"}}); err == nil {
				t.Fatal("unknown query silently accepted")
			}
		})
	}
}

func TestMCPOperatorSettingInvalidFields(t *testing.T) {
	for tool, body := range map[string]string{
		"rest_get_expiry_coverage":        `{"responder_id":"11111111-1111-4111-8111-111111111111","revision":""}`,
		"rest_get_control_plane_keygen":   `{"enabled":true,"decided":false,"control_plane_identities":-1}`,
		"rest_get_single_operator":        `{"enabled":true,"configured":true,"available":true,"sole_operator_standing":null,"zero_trust_approval":false}`,
		"rest_get_tenant_setup_checklist": `{"first_workload_certificate":true}`,
	} {
		view, registered := mcpInventoryViews[tool]
		if !registered {
			t.Fatalf("missing setting projection %s", tool)
		}
		for _, raw := range []string{"null", "{}", body} {
			if _, err := view.result(tool, mcpCallRequest{}, []byte(raw)); err == nil {
				t.Errorf("%s made missing or invalid evidence look real", tool)
			}
		}
	}
}

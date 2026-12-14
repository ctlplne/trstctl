// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

func TestApprovalOperationsMatchEveryQueueAndDecisionSchema(t *testing.T) {
	schemas := New(nil, nil, nil).Spec().Components.Schemas
	kinds := schemas["PendingApprovalRequest"].Properties["resource_kind"].Enum
	seen := make(map[[2]string]bool)
	for _, op := range approvalOperations {
		if !slices.Contains(kinds, op.kind) || len(op.actions) == 0 || op.permission == "" {
			t.Errorf("missing or incomplete approval domain %q", op.kind)
		}
		for _, action := range op.actions {
			pair := [2]string{op.kind, action}
			if seen[pair] || action == "" {
				t.Fatalf("ambiguous or empty operation %q", pair)
			}
			seen[pair] = true
			if !slices.Contains(schemas["PendingApprovalRequest"].ApprovalActions[op.kind], action) {
				t.Errorf("approval catalog omits %s %s", op.kind, action)
			}
			for _, schema := range []string{"PendingApprovalRequest", "Approval", "ApprovalDecision"} {
				if !slices.Contains(schemas[schema].Properties["action"].Enum, action) {
					t.Errorf("%s omits %s %s", schema, op.kind, action)
				}
			}
		}
	}
	// Resource and action enums describe responses. Their cross product
	// does not confer permission for a different operation.
	for _, tc := range []struct {
		kind, action string
		want         authz.Permission
	}{
		{"pam", "activate", authz.AccessApprove},
		{"pam_account", "rotate_disable", authz.AccessApprove},
		{"code_signing", "csr", authz.KeysApprove},
		{"code_signing", "sign", authz.CertsIssue},
		{"secret_scoped_sync", "apply", authz.SecretsWrite},
		{"ssh_trust_rollout", "apply", authz.CertsIssue},
		{"uncertain_delivery", "release", authz.Wildcard},
		{"mcp_tool", "execute", authz.Wildcard},
		{"mcp_tool", "release", ""},
		{"ssh_krl_adoption", "adopt", authz.SSHKRLAdopt},
		{"identity", "activate", ""},
		{"pam", "issue", ""},
		{"unknown", "activate", ""},
		{"pam", "unknown", ""},
	} {
		got, ok := approvalRecordPermission(tc.kind, tc.action)
		if ok != (tc.want != "") || got != tc.want {
			t.Errorf("%s/%s reviewer=%q mapped=%t, want %q", tc.kind, tc.action, got, ok, tc.want)
		}
	}
}

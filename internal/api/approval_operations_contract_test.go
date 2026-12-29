// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The console opens the queue for whoever holds a right that decides a request.
func TestTheConsoleOpensTheQueueForEveryRightThatDecides(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/lib/approvalQueue.ts")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(raw), "export const reviewPermissions = [")
	list, _, found := strings.Cut(list, "] as const")
	if !found {
		t.Fatal("approvalQueue.ts has no list reviewPermissions")
	}
	var console, decides []string
	for _, match := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(list, -1) {
		console = append(console, match[1])
	}
	for _, right := range authz.ApprovalRights() {
		if right != authz.Wildcard {
			decides = append(decides, string(right))
		}
	}
	slices.Sort(console)
	slices.Sort(decides)
	if !slices.Equal(console, decides) {
		t.Errorf("the console opens the queue for %v; the rights that decide are %v", console, decides)
	}
}

func TestApprovalOperationsMatchEveryQueueAndDecisionSchema(t *testing.T) {
	schemas := New(nil, nil, nil).Spec().Components.Schemas
	kinds := schemas["PendingApprovalRequest"].Properties["resource_kind"].Enum
	seen := make(map[[2]string]bool)
	for _, op := range authz.ApprovalOperations() {
		if !slices.Contains(kinds, op.Resource) || len(op.Actions) == 0 || op.Kind.Right() == "" {
			t.Errorf("missing or incomplete approval domain %q", op.Resource)
		}
		for _, action := range op.Actions {
			pair := [2]string{op.Resource, action}
			if seen[pair] || action == "" {
				t.Fatalf("ambiguous or empty operation %q", pair)
			}
			seen[pair] = true
			if !slices.Contains(schemas["PendingApprovalRequest"].ApprovalActions[op.Resource], action) {
				t.Errorf("approval catalog omits %s %s", op.Resource, action)
			}
			for _, schema := range []string{"PendingApprovalRequest", "Approval", "ApprovalDecision"} {
				if !slices.Contains(schemas[schema].Properties["action"].Enum, action) {
					t.Errorf("%s omits %s %s", schema, op.Resource, action)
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
		{projections.RevocationSetApprovalKind, projections.RevocationSetActionCertificates, authz.CertsIssue},
		{projections.RevocationSetApprovalKind, projections.RevocationSetActionIdentities, authz.CertsIssue},
		{projections.UncertainDeliveryApprovalKind, projections.UncertainDeliveryApprovalAction, authz.Wildcard},
		{projections.ServiceReconcileApprovalKind, "reconcile", authz.AccessApprove},
		{secretPromotionApprovalKind, "promote", authz.SecretsWrite},
		{scopedSyncApprovalKind, "apply", authz.SecretsWrite},
		{store.MCPApprovalKind, store.MCPApprovalAction, authz.Wildcard},
		{"managed_key", ManagedKeyActionRotate, authz.KeysApprove},
		{"managed_key", ManagedKeyActionRevoke, authz.KeysApprove},
		{"managed_key", ManagedKeyActionZeroize, authz.KeysApprove},
		{"unknown", "activate", ""},
		{"pam", "unknown", ""},
	} {
		got, ok := approvalRecordPermission(tc.kind, tc.action)
		if ok != (tc.want != "") || got != tc.want {
			t.Errorf("%s/%s reviewer=%q mapped=%t, want %q", tc.kind, tc.action, got, ok, tc.want)
		}
	}
}

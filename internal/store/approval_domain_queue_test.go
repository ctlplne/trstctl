// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// An unauthorized row cannot occupy a page slot or supply a cursor. Keep
// the SQL predicate exact even when actions overlap across domains.
func TestOperationApprovalDomainsFilterBeforePagination(t *testing.T) {
	s := newOperationApprovalStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	cases := []struct {
		right        authz.Permission // "" for a pair that no right decides
		kind, action string
	}{
		{authz.CertsIssue, "identity", "rotate"},
		{authz.SecretsWrite, "secret", "rotate"},
		{authz.AccessApprove, "pam_checkout", "reveal"},
		{authz.KeysApprove, "code_signing", "csr"},
		{authz.CertsIssue, "code_signing", "sign"},
		{authz.AccessApprove, "pam_import", "import"},
		{authz.AccessApprove, "pam_account", "reassign"},
		{authz.AccessApprove, "pam_account", "rotate_disable"},
		{authz.SSHKRLAdopt, "ssh_krl_adoption", "adopt"},
		{authz.Wildcard, "uncertain_delivery", "release"},
		{authz.Wildcard, "mcp_tool", "execute"},
		{"", "pam_checkout", "rotate_disable"},
		{"", "identity", "execute"},
		{"", "ssh_krl_adoption", "apply"},
	}
	var saved []store.OperationApprovalRequest
	for i, c := range cases {
		row := operationApprovalRequest(fmt.Sprintf("77000000-0000-4000-8000-%012d", 700+i), tenantA)
		row.ResourceKind, row.Action = c.kind, c.action
		row.ResourceID = row.ID
		row.IntentDigest = "sha256:review-" + row.ID
		row.CreatedAt, row.ExpiresAt = now, now.Add(time.Hour)
		if err := applyOperationApprovalRequest(ctx, s, row); err != nil {
			t.Fatal(err)
		}
		saved = append(saved, row)
	}
	all := store.AllOperationApprovals()
	only := func(right authz.Permission) store.OperationApprovalVisibility {
		return store.OperationApprovalVisibility{right}
	}
	for _, d := range []store.OperationApprovalVisibility{nil, only(authz.CertsIssue), only(authz.SecretsWrite), only(authz.KeysApprove),
		only(authz.AccessApprove), only(authz.SSHKRLAdopt), only(authz.Wildcard), all} {
		var want, got []string
		for i := len(cases) - 1; i >= 0; i-- {
			if cases[i].right != "" && slices.Contains(d, cases[i].right) {
				want = append(want, saved[i].ID)
			}
		}
		page := store.OperationApprovalListOptions{Visibility: d, Limit: 1, Status: store.ApprovalStatusPending}
		for len(got) <= len(saved) {
			rows, err := s.ListOperationApprovalsPage(ctx, tenantA, page)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				break
			}
			if len(rows) != 1 {
				t.Fatalf("unexpected row count %d", len(rows))
			}
			got = append(got, rows[0].ID)
			page.AfterCreatedAt, page.AfterID = &rows[0].CreatedAt, rows[0].ID
		}
		if !slices.Equal(got, want) {
			t.Errorf("domain %+v got %v want %v", d, got, want)
		}
	}
	// Inbox lookups also use the same domain fence. An empty set is distinct from nil.
	selected := []string{saved[2].ID, saved[8].ID, saved[10].ID}
	for _, tc := range []struct {
		d      store.OperationApprovalVisibility
		tenant string
		ids    []string
		want   string
	}{
		{only(authz.AccessApprove), tenantA, selected, saved[2].ID},
		{only(authz.SSHKRLAdopt), tenantA, selected, saved[8].ID},
		{only(authz.Wildcard), tenantA, selected, saved[10].ID},
		{only(authz.SecretsWrite), tenantA, selected, ""},
		{all, tenantA, []string{}, ""},
		{all, tenantB, selected, ""},
	} {
		rows, err := s.ListOperationApprovalsPage(ctx, tc.tenant, store.OperationApprovalListOptions{
			Visibility: tc.d, RequestIDs: tc.ids, Limit: 1, Status: store.ApprovalStatusPending,
		})
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" && len(rows) != 0 || tc.want != "" && (len(rows) != 1 || rows[0].ID != tc.want) {
			t.Errorf("wrong selected row for domain %+v in %s", tc.d, tc.tenant)
		}
	}
}

// The queue lists a request to the people whose right decides it: for every operation of every
// approval kind, a caller who holds the right of its kind sees it, and a caller who holds any
// other single right does not.
func TestOperationApprovalQueueListsEachKindToTheRightThatDecidesIt(t *testing.T) {
	s := newOperationApprovalStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	type pair struct{ resource, action string }
	ids := map[pair]string{}
	rights := map[authz.Permission]bool{}
	for _, op := range authz.ApprovalOperations() {
		for _, action := range op.Actions {
			row := operationApprovalRequest(fmt.Sprintf("77000000-0000-4000-8000-%012d", 900+len(ids)), tenantA)
			row.ResourceKind, row.Action, row.ResourceID = op.Resource, action, row.ID
			row.IntentDigest = "sha256:review-" + row.ID
			row.CreatedAt, row.ExpiresAt = now, now.Add(time.Hour)
			if err := applyOperationApprovalRequest(ctx, s, row); err != nil {
				t.Fatal(err)
			}
			ids[pair{op.Resource, action}] = row.ID
			rights[op.Kind.Right()] = true
		}
	}
	listed := func(right authz.Permission) map[string]bool {
		visibility := store.OperationApprovalVisibilityFor(func(p authz.Permission) bool { return p == right })
		out := map[string]bool{}
		for after, page := (*time.Time)(nil), ""; ; {
			rows, err := s.ListOperationApprovalsPage(ctx, tenantA, store.OperationApprovalListOptions{
				Visibility: visibility, Limit: 50, Status: store.ApprovalStatusPending, AfterCreatedAt: after, AfterID: page,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				return out
			}
			for _, row := range rows {
				out[row.ID] = true
			}
			after, page = &rows[len(rows)-1].CreatedAt, rows[len(rows)-1].ID
		}
	}
	byRight := map[authz.Permission]map[string]bool{}
	for right := range rights {
		byRight[right] = listed(right)
	}
	for _, op := range authz.ApprovalOperations() {
		for _, action := range op.Actions {
			id := ids[pair{op.Resource, action}]
			for right, seen := range byRight {
				if want := right == op.Kind.Right(); seen[id] != want {
					t.Errorf("%s/%s (%s, decided by %s): listed to the holder of %s = %v, want %v",
						op.Resource, action, op.Kind, op.Kind.Right(), right, seen[id], want)
				}
			}
		}
	}
}

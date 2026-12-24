// SPDX-License-Identifier: BUSL-1.1

package authz

import "testing"

// Every operation of the approval queue names a kind, and every kind has the right that
// decides it and a title: a kind added without an entry is refused here, not found by a
// person who cannot approve it.
func TestEveryApprovalOperationHasAKindWithARight(t *testing.T) {
	for _, op := range ApprovalOperations() {
		if len(op.Actions) == 0 {
			t.Errorf("operation %q has no actions", op.Resource)
		}
		if op.Kind.Right() == "" || op.Kind.Title() == "" {
			t.Errorf("operation %q names kind %q, which has no entry", op.Resource, op.Kind)
		}
		for _, action := range op.Actions {
			if got := ApprovalKindOf(op.Resource, action); got != op.Kind {
				t.Errorf("%s/%s is kind %q, want %q", op.Resource, action, got, op.Kind)
			}
		}
	}
	for _, kind := range ApprovalKinds() {
		if kind.Right() == "" || kind.Title() == "" {
			t.Errorf("kind %q has no right or title", kind)
		}
	}
	if ApprovalKindOf("identity", "unknown") != "" || ApprovalKind("unlisted").Right() != "" {
		t.Error("an unlisted pair or kind must have no kind and no right")
	}
}

// A role holds a right by naming it, by the wildcard or by a broader permission that includes it.
func TestPermissionsGrantingIncludeWildcardAndBroaderPermissions(t *testing.T) {
	got := map[string]bool{}
	for _, p := range PermissionsGranting(CertsRevoke) {
		got[p] = true
	}
	for _, want := range []string{"*", "certs:revoke", "certs:issue"} {
		if !got[want] {
			t.Errorf("permissions granting certs:revoke lack %q: %v", want, got)
		}
	}
	if got["certs:request"] {
		t.Error("certs:request must not grant certs:revoke")
	}
}

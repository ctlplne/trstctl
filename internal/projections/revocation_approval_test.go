// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestRevocationSetApprovalBindsTheExactSet(t *testing.T) {
	members := []RevocationSetMember{
		{ID: "22222222-2222-4222-8222-222222222222", State: "bb"},
		{ID: "11111111-1111-4111-8111-111111111111", State: "aa"},
	}
	resourceID, refs := RevocationSetBinding(RevocationSetActionCertificates, members)
	use := store.OperationApprovalUse{
		ResourceKind: RevocationSetApprovalKind, Action: RevocationSetActionCertificates, ResourceID: resourceID,
		Reason: "keyCompromise", EvidenceRefs: append([]string{"idempotency-key-sha256:ab"}, refs...),
	}
	// The order of the members does not matter; the set, its states and the reason do.
	reordered := []RevocationSetMember{members[1], members[0]}
	if err := ValidateRevocationSetUse(use, RevocationSetActionCertificates, "keyCompromise", reordered); err != nil {
		t.Fatalf("the approved set was refused: %v", err)
	}
	for name, change := range map[string]func() (string, string, []RevocationSetMember){
		"another reason": func() (string, string, []RevocationSetMember) {
			return RevocationSetActionCertificates, "superseded", members
		},
		"another action": func() (string, string, []RevocationSetMember) {
			return RevocationSetActionIdentities, "keyCompromise", members
		},
		"a smaller set": func() (string, string, []RevocationSetMember) {
			return RevocationSetActionCertificates, "keyCompromise", members[:1]
		},
		"a changed fingerprint": func() (string, string, []RevocationSetMember) {
			return RevocationSetActionCertificates, "keyCompromise", []RevocationSetMember{members[0], {ID: members[1].ID, State: "cc"}}
		},
	} {
		action, reason, set := change()
		if err := ValidateRevocationSetUse(use, action, reason, set); !errors.Is(err, store.ErrApprovalDrifted) {
			t.Errorf("%s: err = %v, want ErrApprovalDrifted", name, err)
		}
	}
}

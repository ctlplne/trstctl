// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"testing"

	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/store"
)

func TestManagedLeafApprovalBindsExactPublicIssuanceRequest(t *testing.T) {
	leaf := CAEndEntityInventoried{
		CAID: "active-ca", RequestedCAID: "original-ca", RotationRouted: true,
		CSRSHA256: "csr-digest", RequestedTTLSeconds: 3600,
		ProfileName: "server", ProfileID: "profile-id", ProfileVersion: 2,
		ProfileSpecDigest: "profile-digest",
	}
	leaf.Approval = &store.OperationApprovalUse{
		RequestID: "request-id", ResourceKind: "ca_authority", ResourceID: leaf.CAID,
		Action: "issue", FromState: "active", ToState: "issued", TargetVersion: 1,
		EvidenceRefs: caevent.ManagedLeafApprovalEvidence(leaf.CSRSHA256,
			leaf.RequestedTTLSeconds, leaf.ProfileName, leaf.ProfileID,
			leaf.ProfileVersion, leaf.ProfileSpecDigest, leaf.RequestedCAID, leaf.CAID),
	}
	if err := ValidateManagedLeafApprovalBinding(leaf, CAEndEntityApprovedInventorySchemaVersion); err != nil {
		t.Fatalf("exact approval rejected: %v", err)
	}
	for _, mutate := range []struct {
		name string
		edit func(*CAEndEntityInventoried)
	}{
		{"issuer", func(v *CAEndEntityInventoried) { v.CAID = "other-ca" }},
		{"requested issuer", func(v *CAEndEntityInventoried) { v.RequestedCAID = "other-ca" }},
		{"request digest", func(v *CAEndEntityInventoried) { v.CSRSHA256 = "other-digest" }},
		{"validity", func(v *CAEndEntityInventoried) { v.RequestedTTLSeconds++ }},
		{"profile revision", func(v *CAEndEntityInventoried) { v.ProfileVersion++ }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			changed := leaf
			mutate.edit(&changed)
			if err := ValidateManagedLeafApprovalBinding(changed, CAEndEntityApprovedInventorySchemaVersion); err == nil {
				t.Fatal("changed issuance request kept its approval binding")
			}
		})
	}
	if err := ValidateManagedLeafApprovalBinding(leaf, CAEndEntityInventorySchemaVersion); err == nil {
		t.Fatal("historical event version accepted approval evidence")
	}
}

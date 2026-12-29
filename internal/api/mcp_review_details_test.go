// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

func TestMCPApprovalShowsOnlyPublicAssignmentAndRecoveryFacts(t *testing.T) {
	const owner = "22222222-2222-4222-8222-222222222222"
	const certID = "11111111-1111-4111-8111-111111111111"
	const leaf = "certificate/" + certID
	const hidden = "confidential-operator-note"
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.SetPathValue("version", "1")
	project := func(operation string, request any) orchestrator.OperationApprovalIntent {
		t.Helper()
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		intent := orchestrator.OperationApprovalIntent{ResourceName: "review", EvidenceRefs: []string{"operation:" + operation, "request:committed"}}
		describeMCPReview(req, operation, body, &intent)
		if strings.ContainsAny(intent.ResourceName+strings.Join(intent.EvidenceRefs, ""), "/") || strings.Contains(intent.ResourceName+strings.Join(intent.EvidenceRefs, ""), hidden) || !slices.Contains(intent.EvidenceRefs, "request:committed") {
			t.Fatal("sensitive text entered the approval or a bound reference was lost")
		}
		return intent
	}
	payload := ownershipAssignmentRequest{OwnerID: owner, InventoryIDs: []string{leaf}, Reason: hidden}
	view := project("assignOwnership", payload)
	if !strings.Contains(view.ResourceName, owner) || !strings.Contains(view.ResourceName, "certificate "+certID) || !slices.Contains(view.EvidenceRefs, "inventory:certificate:"+certID) {
		t.Error("the single target and proposed owner must be visible")
	}
	if !slices.Contains(view.EvidenceRefs, "proposed-owner:"+owner) {
		t.Fatal("a single public certificate proposal must bind the proposed owner independently of its label")
	}
	for _, ids := range [][]string{{"identity/" + certID}, {"secret/" + certID}, {"certificate/" + hidden}, {leaf, leaf}} {
		candidate := payload
		candidate.InventoryIDs = ids
		if slices.Contains(project("assignOwnership", candidate).EvidenceRefs, "proposed-owner:"+owner) {
			t.Fatal("owner lookup hints must be limited to a single canonical certificate")
		}
	}
	payload.InventoryIDs = append(payload.InventoryIDs, "secret/"+hidden, hidden+"/"+owner)
	view = project("assignOwnership", payload)
	if !strings.Contains(view.ResourceName, "3 inventory records") || !strings.Contains(view.ResourceName, "2 private references omitted") || len(view.EvidenceRefs) != 3 {
		t.Error("review should distinguish displayed records from omitted references")
	}
	payload.OwnerID = hidden
	if view := project("assignOwnership", payload); view.ResourceName != "review" {
		t.Error("noncanonical owner reference was displayed")
	}
	if view := project("other", payload); view.ResourceName != "review" {
		t.Error("unrelated tool review changed")
	}
	view = project("restoreProfileVersion", profileRestoreRequest{ExpectedActiveVersion: 2, Reason: hidden})
	if view.TargetVersion != 2 || !strings.Contains(view.ResourceName, "restore version 1 over active version 2") {
		t.Error("review lost source or active version")
	}
	req.SetPathValue("version", hidden)
	if view := project("restoreProfileVersion", profileRestoreRequest{ExpectedActiveVersion: 2, Reason: hidden}); view.TargetVersion != 0 {
		t.Error("unparseable source was made reviewable")
	}
}

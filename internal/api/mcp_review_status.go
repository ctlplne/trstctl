// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/rehearsal"
)

func mcpReviewPageSelectors(request mcpCallRequest) error {
	for _, value := range request.Query {
		if strings.TrimSpace(value) == "" {
			return errStatus(http.StatusBadRequest, "Omit empty review filters.")
		}
	}
	return nil
}

// The queue has already checked the reviewer's authority over this record.
// Never forward the intent digest, requester, target, names or evidence. A
// status tool is not enough information to cast an informed vote.
func mcpApprovalStatus(raw json.RawMessage) (mcpserver.Finding, error) {
	var row ApprovalRequestRecord
	if err := json.Unmarshal(raw, &row); err != nil {
		return mcpserver.Finding{}, err
	}
	_, pair := approvalRecordPermission(row.ResourceKind, row.Action)
	at, createdErr := time.Parse(time.RFC3339Nano, row.CreatedAt)
	end, expiryErr := time.Parse(time.RFC3339Nano, row.ExpiresAt)
	if !pair || !validUUIDText(row.ID) || !validApprovalStatus(row.Status) || createdErr != nil || expiryErr != nil || row.ApprovalCount < 0 || row.RequiredApprovals < 1 {
		return mcpserver.Finding{}, errors.New("invalid approval status")
	}
	attrs := map[string]string{
		"request_id": row.ID, "resource_kind": row.ResourceKind, "action": row.Action, "status": row.Status,
		"approval_count": strconv.Itoa(row.ApprovalCount), "required_approvals": strconv.Itoa(row.RequiredApprovals),
		"created_at": at.UTC().Format(time.RFC3339Nano), "expires_at": end.UTC().Format(time.RFC3339Nano),
	}
	attrs["about"], attrs["requester"] = row.ResourceName, row.Requester
	quoteAttributes(attrs, "about", "requester")
	summary := fmt.Sprintf("%s %s review is %s. Review the exact request in Approvals before deciding.", row.ResourceKind, row.Action, row.Status)
	return mcpInventoryRecord("operation_approval", row.ID, "approval_requests", summary, time.Now().UTC(), attrs), nil
}

func mcpAccessRequestStatus(raw json.RawMessage) (mcpserver.Finding, error) {
	var row accessChangeRequestResponse
	if err := json.Unmarshal(raw, &row); err != nil {
		return mcpserver.Finding{}, err
	}
	if !validUUIDText(row.ID) ||
		!slices.Contains([]string{"grant", "modify", "revoke", "rotate", "deploy", "break_glass"}, row.RequestedAction) ||
		!slices.Contains([]string{"pending", "approved", "denied"}, row.Status) || row.RequiredApprovals < 1 || row.ApprovalCount < 0 || row.UpdatedAt.IsZero() {
		return mcpserver.Finding{}, errors.New("invalid access request status")
	}
	attrs := map[string]string{
		"request_id":       row.ID,
		"requested_action": row.RequestedAction, "status": row.Status,
		"approval_count": strconv.Itoa(row.ApprovalCount), "required_approvals": strconv.Itoa(row.RequiredApprovals),
	}
	summary := fmt.Sprintf("Access request to %s is %s. Check the target independently for effective access.", row.RequestedAction, row.Status)
	return mcpInventoryRecord("access_change", row.ID, "access_requests", summary, row.UpdatedAt, attrs), nil
}

func mcpScenarioStatus(raw json.RawMessage) (mcpserver.Finding, error) {
	var row rehearsalScenarioResponse
	if err := json.Unmarshal(raw, &row); err != nil {
		return mcpserver.Finding{}, err
	}
	if !validUUIDText(row.ID) || row.Revision < 1 || !slices.Contains(rehearsal.Kinds(), rehearsal.Kind(row.Kind)) || row.UpdatedAt.IsZero() {
		return mcpserver.Finding{}, errors.New("invalid rehearsal scenario")
	}
	revision := strconv.FormatInt(row.Revision, 10)
	return mcpInventoryRecord("rehearsal_scenario", row.ID, "rehearsal_scenarios", "Saved scenario at revision "+revision+". Check run history for execution evidence.", row.UpdatedAt, map[string]string{"scenario_id": row.ID, "revision": revision, "kind": row.Kind}), nil
}

func mcpRunStatus(raw json.RawMessage) (mcpserver.Finding, error) {
	var row rehearsalRunResponse
	if err := json.Unmarshal(raw, &row); err != nil {
		return mcpserver.Finding{}, err
	}
	if !validUUIDText(row.ID) || !validUUIDText(row.ScenarioID) || row.ScenarioRevision < 1 ||
		!rehearsalModes[rehearsal.Mode(row.Mode)] || row.StartedAt.IsZero() || row.Status != "running" && row.Status != "completed" {
		return mcpserver.Finding{}, errors.New("invalid rehearsal run")
	}
	verdicts := []rehearsal.Verdict{rehearsal.VerdictMatched, rehearsal.VerdictBlocked, rehearsal.VerdictDiverged}
	if row.Status == "completed" && !slices.Contains(verdicts, rehearsal.Verdict(row.Verdict)) || row.Status == "running" && row.Verdict != "" {
		return mcpserver.Finding{}, errors.New("invalid rehearsal verdict")
	}
	revision := strconv.FormatInt(row.ScenarioRevision, 10)
	at := row.StartedAt
	if row.CompletedAt != nil {
		at = *row.CompletedAt
	}
	summary := fmt.Sprintf("%s for scenario revision %s is %s.", row.Mode, revision, row.Status)
	if row.Verdict != "" {
		summary += " Recorded verdict " + row.Verdict + "."
	}
	if rehearsal.Mode(row.Mode) != rehearsal.ModeLiveObservation {
		summary += " Only a live observation records production behavior."
	}
	return mcpInventoryRecord("rehearsal_run", row.ID, "rehearsal_runs", summary, at, map[string]string{
		"run_id": row.ID, "scenario_id": row.ScenarioID,
		"scenario_revision": revision,
		"mode":              row.Mode, "status": row.Status, "verdict": row.Verdict,
	}), nil
}

// The rehearsal endpoints use their own array names and cap each listing.
// They have no cursor, so at the boundary completeness is unknown.
func mcpRehearsalHistory(tool string, body []byte) (mcpCallResponse, error) {
	var page struct {
		Runs      []json.RawMessage `json:"runs"`
		Scenarios []json.RawMessage `json:"scenarios"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return mcpCallResponse{}, err
	}
	rows, project := page.Scenarios, mcpScenarioStatus
	if tool == "rest_list_rehearsal_runs" {
		rows, project = page.Runs, mcpRunStatus
	}
	if rows == nil || len(rows) > rehearsalListLimit {
		return mcpCallResponse{}, errors.New("invalid rehearsal listing")
	}
	findings := make([]mcpserver.Finding, 0, len(rows))
	var refs []string
	for _, raw := range rows {
		f, err := project(raw)
		if err != nil {
			return mcpCallResponse{}, err
		}
		findings = append(findings, f)
		refs = append(refs, f.EvidenceIDs...)
	}
	complete := len(rows) < rehearsalListLimit
	text := fmt.Sprintf("Returned %d rehearsal records.", len(rows))
	if !complete {
		text += " The history reached its limit. Use an exact ID to check a specific record."
	}
	result := mcpResult(tool, text, refs, findings)
	result.Truncated = !complete
	result.Sufficient = &complete
	return result, nil
}

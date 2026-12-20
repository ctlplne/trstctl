// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/switchkit"
)

// Results describe the visible batch, not its source data. Never pass through
// exported records, endpoint addresses, operator text, raw digests or CA data.
var errMCPSwitching = errors.New("invalid switching result")

func mcpSwitchingBody(body json.RawMessage) error {
	if raw := bytes.TrimSpace(body); len(raw) == 0 || raw[0] != '{' {
		return errStatus(http.StatusBadRequest, "provide the preview request in body")
	}
	return nil // The native preview validates the full request.
}

func mcpSwitchingID(req mcpCallRequest) string {
	if id := strings.TrimSpace(req.PathParams["id"]); id != "" {
		return id
	}
	return strings.TrimSpace(req.Subject)
}

func mcpSwitchingTarget(req mcpCallRequest) error {
	if _, ok := mcpPublicUUID(mcpSwitchingID(req)); !ok {
		return errStatus(http.StatusBadRequest, "provide a canonical import or wave ID")
	}
	return nil
}

func mcpSwitchingNumber(req mcpCallRequest, key string, lo, hi int) error {
	if val, ok := req.Query[key]; ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < lo || n > hi {
			return errStatus(http.StatusBadRequest, fmt.Sprintf("%s must be between %d and %d", key, lo, hi))
		}
	}
	return nil
}

func mcpSwitchingImportLimit(req mcpCallRequest) error {
	return mcpSwitchingNumber(req, "limit", 1, 100)
}

func mcpSwitchingRowSelectors(req mcpCallRequest) error {
	if err := mcpSwitchingTarget(req); err != nil {
		return err
	}
	if err := mcpSwitchingNumber(req, "limit", 1, 1000); err != nil {
		return err
	}
	if err := mcpSwitchingNumber(req, "after", 0, math.MaxInt32); err != nil {
		return err
	}
	if v, ok := req.Query["outcome"]; ok && !switchingOutcomes[strings.TrimSpace(v)] {
		return errStatus(http.StatusBadRequest, "provide a supported import outcome")
	}
	if v, ok := req.Query["watch_status"]; ok && !switchingWatchStatuses[strings.TrimSpace(v)] {
		return errStatus(http.StatusBadRequest, "provide a supported endpoint watch status")
	}
	return nil
}

func mcpImportTotals(total int, counts map[string]int) (map[string]string, error) {
	if total < 1 || total > switchkit.MaxRows || counts == nil {
		return nil, errMCPSwitching
	}
	attrs := map[string]string{"rows_total": strconv.Itoa(total)}
	remaining := total
	for k, n := range counts {
		if !switchingOutcomes[k] || n < 0 || n > remaining {
			return nil, errMCPSwitching
		}
		remaining -= n
	}
	if remaining != 0 {
		return nil, errMCPSwitching
	}
	for k := range switchingOutcomes {
		attrs[k] = strconv.Itoa(counts[k])
	}
	return attrs, nil
}

func mcpSwitchingDigest(value string) bool {
	fp, ok := strings.CutPrefix(value, "sha256:")
	return ok && mcpPublicFingerprint(fp)
}

func mcpImportPreview(_ mcpCallRequest, raw json.RawMessage) (mcpserver.Finding, error) {
	var preview switchingImportPreview
	if json.Unmarshal(raw, &preview) != nil ||
		!mcpSwitchingDigest(preview.Digest) ||
		preview.Known < 0 ||
		preview.Known > preview.Rows ||
		len(preview.Owners) > preview.Rows {
		return mcpserver.Finding{}, errMCPSwitching
	}
	attrs, err := mcpImportTotals(preview.Rows, preview.Counts)
	if err != nil {
		return mcpserver.Finding{}, err
	}
	created := 0
	for _, o := range preview.Owners {
		if o.Create {
			created++
		}
	}
	attrs["new_owners"] = strconv.Itoa(created)
	attrs["already_known"] = strconv.Itoa(preview.Known)
	attrs["sample_truncated"] = strconv.FormatBool(preview.ItemsTruncated)
	text := "Preview only. Review the same export and column mapping or account order at POST /api/v1/switching/imports/preview. Set preview_digest to its current digest. Compare the approval evidence before applying."
	return mcpInventoryRecord("switching_import_preview", "current", "switching_imports", text, time.Now().UTC(), attrs), nil
}

func mcpWavePreview(req mcpCallRequest, raw json.RawMessage) (mcpserver.Finding, error) {
	var p switchingWavePreview
	var draft switchingWaveRequest
	if json.Unmarshal(req.Body, &draft) != nil ||
		json.Unmarshal(raw, &p) != nil ||
		!mcpSwitchingDigest(p.Digest) ||
		p.Name != strings.TrimSpace(draft.Name) ||
		p.ImportID != mcpSwitchingID(req) ||
		!validUUIDText(p.ImportID) ||
		p.Rows == nil ||
		p.Excluded == nil ||
		p.StopRenewing == nil ||
		len(p.StopRenewing) != len(p.Rows) ||
		len(draft.Assignments) == 0 ||
		len(draft.Assignments) > maxSwitchingWaveRows ||
		len(p.Rows)+len(p.Excluded) != len(draft.Assignments) {
		return mcpserver.Finding{}, errMCPSwitching
	}
	// A duplicate assignment can be excluded independently of the first.
	wanted := map[int]int{}
	targets := map[int]string{}
	for _, a := range draft.Assignments {
		target := strings.TrimSpace(a.TargetID)
		if a.Row < 1 || target == "" {
			return mcpserver.Finding{}, errMCPSwitching
		}
		if wanted[a.Row] == 0 {
			targets[a.Row] = target
		}
		wanted[a.Row]++
	}
	approvals := 0
	for i, row := range p.Rows {
		if wanted[row.Row] < 1 ||
			targets[row.Row] != row.Target.ID ||
			!mcpPublicFingerprint(row.ImportedFingerprint) ||
			p.StopRenewing[i] != row.ImportedFingerprint {
			return mcpserver.Finding{}, errMCPSwitching
		}
		wanted[row.Row]--
		delete(targets, row.Row)
		if row.ApprovalRequired {
			approvals++
		}
	}
	for _, row := range p.Excluded {
		if wanted[row.Row] < 1 {
			return mcpserver.Finding{}, errMCPSwitching
		}
		wanted[row.Row]--
	}
	attrs := map[string]string{
		"import_id": p.ImportID, "planned": strconv.Itoa(len(p.Rows)),
		"excluded": strconv.Itoa(len(p.Excluded)), "approvals_required": strconv.Itoa(approvals),
	}
	text := "Preview only. No renewal changed. Check targets, authority and excluded rows at POST /api/v1/switching/imports/{id}/waves/preview using the same name, assignments and issuer. Set preview_digest to its current digest."
	return mcpInventoryRecord("switching_wave_preview", p.ImportID, "switching_waves", text, time.Now().UTC(), attrs), nil
}

func mcpImportFinding(raw json.RawMessage, expected string) (mcpserver.Finding, error) {
	var row switchingImportView
	if json.Unmarshal(raw, &row) != nil ||
		!validUUIDText(row.ID) ||
		expected != "" && row.ID != expected ||
		row.CreatedAt.IsZero() ||
		row.Status != "recording" && row.Status != "completed" ||
		row.RowsRecorded < 0 ||
		row.RowsApplied < 0 ||
		row.RowsApplied > row.RowsRecorded ||
		row.RowsRecorded > row.RowsTotal ||
		row.Status == "completed" && row.RowsRecorded != row.RowsTotal {
		return mcpserver.Finding{}, errMCPSwitching
	}
	attrs, err := mcpImportTotals(row.RowsTotal, row.Counts)
	if err != nil {
		return mcpserver.Finding{}, err
	}
	attrs["import_id"] = row.ID
	attrs["status"] = row.Status
	attrs["rows_recorded"] = strconv.Itoa(row.RowsRecorded)
	attrs["rows_applied"] = strconv.Itoa(row.RowsApplied)
	attrs["created_at"] = row.CreatedAt.UTC().Format(time.RFC3339Nano)
	text := fmt.Sprintf("Import %s. %d of %d rows recorded. Import alone does not transfer renewal.", row.Status, row.RowsRecorded, row.RowsTotal)
	return mcpInventoryRecord("switching_import", row.ID, "switching_imports", text, time.Now().UTC(), attrs), nil
}

func mcpWaveFinding(raw json.RawMessage, id string, list bool) (mcpserver.Finding, error) {
	var w switchingWaveView
	if json.Unmarshal(raw, &w) != nil ||
		!validUUIDText(w.ID) ||
		!validUUIDText(w.ImportID) ||
		list && w.ImportID != id ||
		!list && w.ID != id ||
		w.Status != "cut_over" && w.Status != "rolled_back" ||
		w.Rows == nil ||
		len(w.Rows) > maxSwitchingWaveRows ||
		w.Withdrawn != nil && (*w.Withdrawn < 0 || w.Status != "rolled_back") ||
		w.CreatedAt.IsZero() ||
		w.CanResume && !w.Preparing ||
		w.Preparing && w.Status != "cut_over" {
		return mcpserver.Finding{}, errMCPSwitching
	}
	paused := 0
	for _, row := range w.Rows {
		if row.Row <= 0 || row.WatchStatus != "" && !switchingWatchStatuses[row.WatchStatus] {
			return mcpserver.Finding{}, errMCPSwitching
		}
		if row.RenewalPaused {
			paused++
		}
	}
	attrs := map[string]string{
		"wave_id": w.ID, "import_id": w.ImportID, "status": w.Status, "rows": strconv.Itoa(len(w.Rows)),
		"preparing": strconv.FormatBool(w.Preparing), "can_resume": strconv.FormatBool(w.CanResume),
		"renewals_paused": strconv.Itoa(paused),
		"created_at":      w.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	if w.Withdrawn != nil {
		attrs["deploys_withdrawn"] = strconv.Itoa(*w.Withdrawn)
	}
	text := "Recorded transfer state " + w.Status + ". Verify each endpoint separately."
	if w.Status == "rolled_back" && w.Withdrawn == nil {
		text += " This historical rollback has no withdrawal count."
	}
	if w.Preparing {
		text = "Transfer preparation is incomplete. Check the saved assignments before resuming."
	}
	return mcpInventoryRecord("switching_wave", w.ID, "switching_waves", text, time.Now().UTC(), attrs), nil
}

func mcpImportRowFinding(raw json.RawMessage, req mcpCallRequest, after int) (mcpserver.Finding, int, error) {
	var row switchingImportRowView
	if json.Unmarshal(raw, &row) != nil ||
		row.Row <= after ||
		row.Row > math.MaxInt32 ||
		!switchingOutcomes[row.Outcome] ||
		row.WatchStatus != "" && !switchingWatchStatuses[row.WatchStatus] ||
		req.Query["outcome"] != "" && row.Outcome != req.Query["outcome"] ||
		req.Query["watch_status"] != "" && row.WatchStatus != req.Query["watch_status"] {
		return mcpserver.Finding{}, 0, errMCPSwitching
	}
	number := strconv.Itoa(row.Row)
	id := mcpSwitchingID(req)
	attrs := map[string]string{"import_id": id, "row_number": number, "outcome": row.Outcome, "watch_status": row.WatchStatus,
		"owner_assigned":       strconv.FormatBool(row.OwnerID != ""),
		"certificate_recorded": strconv.FormatBool(row.CertificateID != ""), "gaps": strconv.Itoa(len(row.Gaps)),
	}
	return mcpInventoryRecord("switching_import_row", id+":"+number, "switching_import_rows", "Row "+number+" is "+row.Outcome+".", time.Now().UTC(), attrs), row.Row, nil
}

// Rows use a numeric after marker. The imports listing has only a limit.
// The wave history has no paging, so cap its returned evidence explicitly.
func mcpSwitchingPage(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	const recentWaves = 100
	var page struct {
		Items []json.RawMessage `json:"items"`
		After string            `json:"next_after"`
	}
	id := mcpSwitchingID(req)
	single := tool == "rest_get_switching_import" || tool == "rest_get_switching_wave"
	if single {
		page.Items = []json.RawMessage{body}
	} else if json.Unmarshal(body, &page) != nil || page.Items == nil {
		return mcpCallResponse{}, errMCPSwitching
	}
	limit, _ := strconv.Atoi(req.Query["limit"])
	after, _ := strconv.Atoi(req.Query["after"])
	partial := false
	switch tool {
	case "rest_list_switching_waves":
		if len(page.Items) > recentWaves {
			page.Items = page.Items[:recentWaves]
			partial = true
		}
	case "rest_list_switching_imports", "rest_list_switching_import_rows":
		if limit < 1 || len(page.Items) > limit {
			return mcpCallResponse{}, errMCPSwitching
		}
		partial = len(page.Items) == limit
	}
	findings := make([]mcpserver.Finding, 0, len(page.Items))
	var refs []string
	for _, raw := range page.Items {
		var finding mcpserver.Finding
		var err error
		switch tool {
		case "rest_list_switching_import_rows":
			finding, after, err = mcpImportRowFinding(raw, req, after)
		case "rest_list_switching_imports", "rest_get_switching_import":
			finding, err = mcpImportFinding(raw, id)
		case "rest_list_switching_waves", "rest_get_switching_wave":
			finding, err = mcpWaveFinding(raw, id, !single)
		default:
			return mcpCallResponse{}, errMCPSwitching
		}
		if err != nil {
			return mcpCallResponse{}, err
		}
		findings = append(findings, finding)
		refs = append(refs, finding.EvidenceIDs...)
	}
	text := fmt.Sprintf("%d matching records on this page.", len(findings))
	if len(findings) == 1 {
		text = "1 matching record on this page."
	}
	if single {
		text = findings[0].Summary
	}
	if tool == "rest_list_switching_import_rows" {
		if partial != (page.After != "") || partial && page.After != strconv.Itoa(after) {
			return mcpCallResponse{}, errMCPSwitching
		}
		if partial {
			text += " Continue with next_cursor as query.after and keep the same filters."
		}
	} else if page.After != "" {
		return mcpCallResponse{}, errMCPSwitching
	} else if partial {
		text += " The list reached its limit. Look up a known ID directly."
	}
	result := mcpResult(tool, text, refs, findings)
	result.Truncated = partial
	result.NextCursor = page.After
	complete := !partial
	result.Sufficient = &complete
	return result, nil
}

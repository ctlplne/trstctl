// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

var errMCPSecretPlan = errors.New("invalid secret project preview")

func mcpPlanProject(req mcpCallRequest) string {
	if id := strings.TrimSpace(req.PathParams["project"]); id != "" {
		return id
	}
	return strings.TrimSpace(req.Subject)
}

func validateMCPProject(req mcpCallRequest) error {
	if !secretProjectSlug.MatchString(mcpPlanProject(req)) {
		return errStatus(http.StatusBadRequest, "Set path_params.project to a project slug.")
	}
	return nil
}

func validateMCPPromotionBody(raw json.RawMessage) error {
	var draft secretPromotionRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !json.Valid(raw) || decoder.Decode(&draft) != nil || !secretProjectSlug.MatchString(draft.From) || !secretProjectSlug.MatchString(draft.To) || draft.From == draft.To || !validSecretFolder(draft.Folder) {
		return errStatus(http.StatusBadRequest, "Supply different source and target environments in body.from and body.to and optionally a relative body.folder.")
	}
	return nil
}

func validateMCPRestoreBody(raw json.RawMessage) error {
	var draft secretRestoreRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !json.Valid(raw) || decoder.Decode(&draft) != nil || !secretProjectSlug.MatchString(draft.Environment) || draft.At.IsZero() || !validSecretFolder(draft.Folder) {
		return errStatus(http.StatusBadRequest, "Supply body.environment, a past RFC 3339 body.at and optionally a relative body.folder.")
	}
	return nil
}

// Return only reconciled totals. The native planner checks all permissions
// and has the full item lists, names, references, reasons and apply digest.
func mcpPromotionPreview(req mcpCallRequest, raw json.RawMessage) (mcpserver.Finding, error) {
	var draft secretPromotionRequest
	var plan secretPromotionPlan
	if json.Unmarshal(req.Body, &draft) != nil || json.Unmarshal(raw, &plan) != nil ||
		plan.Project != mcpPlanProject(req) || plan.From != draft.From || plan.To != draft.To || plan.Folder != draft.Folder ||
		!mcpPublicFingerprint(plan.PlanDigest) || plan.Items == nil || len(plan.Items) > secretPromotionLimit ||
		plan.Kept == nil || len(plan.Kept) > secretPromotionKeptLimit {
		return mcpserver.Finding{}, errMCPSecretPlan
	}
	counts := map[string]int{secretPromotionCreate: 0, secretPromotionUpdate: 0, secretPromotionUnchanged: 0, secretPromotionBlocked: 0}
	for _, item := range plan.Items {
		if _, known := counts[item.Action]; !known {
			return mcpserver.Finding{}, errMCPSecretPlan
		}
		counts[item.Action]++
	}
	if counts[secretPromotionCreate]+counts[secretPromotionUpdate] != plan.Changes || counts[secretPromotionBlocked] != plan.Blocked {
		return mcpserver.Finding{}, errMCPSecretPlan
	}
	// The native list of target-only names is bounded. Never call it a total.
	counts["target_only_listed"] = len(plan.Kept)
	counts["changes"] = plan.Changes
	return mcpProjectTotals("promotion", counts), nil
}

func mcpRestorePreview(req mcpCallRequest, raw json.RawMessage) (mcpserver.Finding, error) {
	var draft secretRestoreRequest
	var plan secretRestorePlan
	if json.Unmarshal(req.Body, &draft) != nil || json.Unmarshal(raw, &plan) != nil ||
		plan.Project != mcpPlanProject(req) || plan.Environment != draft.Environment || plan.Folder != draft.Folder ||
		plan.At.IsZero() || !plan.At.Equal(draft.At) || !mcpPublicFingerprint(plan.PlanDigest) || plan.Items == nil || len(plan.Items) > secretPromotionLimit {
		return mcpserver.Finding{}, errMCPSecretPlan
	}
	counts := map[string]int{secretRestoreRestore: 0, secretRestoreDeleted: 0, secretRestoreUnchanged: 0, secretRestoreBlocked: 0, secretRestoreCreatedSince: 0}
	for _, item := range plan.Items {
		if _, known := counts[item.Action]; !known {
			return mcpserver.Finding{}, errMCPSecretPlan
		}
		counts[item.Action]++
	}
	if counts[secretRestoreRestore]+counts[secretRestoreDeleted] != plan.Changes || counts[secretRestoreBlocked] != plan.Blocked {
		return mcpserver.Finding{}, errMCPSecretPlan
	}
	counts["changes"] = plan.Changes
	return mcpProjectTotals("restore", counts), nil
}

func mcpProjectTotals(operation string, counts map[string]int) mcpserver.Finding {
	attrs := make(map[string]string, len(counts))
	for name, n := range counts {
		attrs[name] = strconv.Itoa(n)
	}
	text := fmt.Sprintf("Preview only. Planned changes %d. Blocked items %d. ", counts["changes"], counts["blocked"])
	if counts["blocked"] != 0 {
		text += "Resolve blockers before applying any changes. "
	}
	text += "Review the affected names and versions using the same request at POST /api/v1/secrets/projects/{project}/" + operation + "s/preview. Use that response's plan_digest after independent review."
	return mcpInventoryRecord("secret_"+operation+"_preview", "plan", "secret_projects", text, time.Now().UTC(), attrs)
}

// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func mcpVerificationTarget(req mcpCallRequest) string {
	if id := strings.TrimSpace(req.PathParams["id"]); id != "" {
		return id
	}
	return strings.TrimSpace(req.Subject)
}

func mcpVerificationTargetSelector(req mcpCallRequest) error {
	if id, ok := mcpPublicUUID(mcpVerificationTarget(req)); !ok || id == store.ZeroUUID {
		return errStatus(http.StatusBadRequest, "provide the exact deployment target ID")
	}
	return nil
}

// Report only whether a verification address is configured and how many
// suggestions the native route returned. Neither fact proves a live TLS read.
// Keep addresses, revisions and discovery details out of model context.
func mcpVerificationTargetResult(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var page VerificationSuggestions
	invalid := errors.New("invalid target verification summary")
	if json.Unmarshal(body, &page) != nil || page.TargetID != mcpVerificationTarget(req) ||
		mcpVerificationTargetSelector(req) != nil || page.Suggestions == nil {
		return mcpCallResponse{}, invalid
	}
	for _, row := range page.Suggestions {
		if strings.TrimSpace(row.Address) == "" || len(row.Evidence) == 0 {
			return mcpCallResponse{}, invalid
		}
	}
	attrs := map[string]string{
		"target_id": page.TargetID, "configured": strconv.FormatBool(page.VerifyAddress != ""),
		"suggestion_count": strconv.Itoa(len(page.Suggestions)),
	}
	const summary = "This count covers the returned suggestions. Review addresses in the console. Verify the served certificate separately."
	f := mcpInventoryRecord("target_verification", page.TargetID, "deployment_targets", summary, time.Time{}, attrs)
	result := mcpResult(tool, summary, f.EvidenceIDs, []mcpserver.Finding{f})
	// This is a summary. Candidates are withheld, so it cannot support a choice.
	complete := false
	result.Sufficient = &complete
	return result, nil
}

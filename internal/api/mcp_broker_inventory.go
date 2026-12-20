// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

const (
	mcpPAMTargets   = "rest_list_pam_targets"
	mcpPAMCheckouts = "rest_list_pam_checkouts"
	mcpPAMEmergency = "rest_list_pam_emergency_grants"
)

var errMCPBrokerInventory = errors.New("invalid privileged access inventory")

// A redaction marker is never an addressable record, even when passing
// the marker itself to the redactor leaves the string unchanged.
func mcpBrokerTargetLabel(value string) bool {
	switch value {
	case "", ".", "..", "[redacted]":
		return false
	}
	return mcpLeaseLabel(value) == value
}

// The target is identified by both its type and its ID. Require the exact
// path labels so trimming or subject fallback cannot change the selection.
func mcpBrokerTargetPath(req mcpCallRequest) error {
	invalid := func() error {
		return errStatus(http.StatusBadRequest, "provide exactly path_params.target_type and path_params.id from the privileged access target list")
	}
	if req.Subject != "" || len(req.PathParams) != 2 {
		return invalid()
	}
	for _, key := range []string{"target_type", "id"} {
		value := req.PathParams[key]
		if !mcpBrokerTargetLabel(value) {
			return invalid()
		}
	}
	return nil
}

// The native GET enforces access:read and resolves the caller's tenant.
// Return the same fields as the listing only for the exact requested pair.
func mcpBrokerTargetDetail(tool string, req mcpCallRequest, raw []byte) (mcpCallResponse, error) {
	if mcpBrokerTargetPath(req) != nil || !mcpUniqueObjectKeys(raw) {
		return mcpCallResponse{}, errMCPBrokerInventory
	}
	f, err := mcpBrokerRecord(mcpPAMTargets, raw)
	if err != nil || f.Attributes["target_type"] != req.PathParams["target_type"] || f.Attributes["target_id"] != req.PathParams["id"] {
		return mcpCallResponse{}, errMCPBrokerInventory
	}
	out := mcpResult(tool, f.Summary, f.EvidenceIDs, []mcpserver.Finding{f})
	complete := true
	out.Sufficient = &complete
	return out, nil
}

// These three native reads have no cursor. Checkouts can return up to 500
// records. The emergency grant history stops at 200 without telling the
// caller whether any older grants exist.
func mcpBrokerInventory(tool string, raw []byte) (mcpCallResponse, error) {
	const limit = 200
	var page struct {
		Items []json.RawMessage `json:"items"`
	}
	if !mcpUniqueObjectKeys(raw) || json.Unmarshal(raw, &page) != nil || page.Items == nil {
		return mcpCallResponse{}, errMCPBrokerInventory
	}
	truncated := len(page.Items) > limit || tool == mcpPAMEmergency && len(page.Items) == limit
	rows := page.Items[:min(len(page.Items), limit)]
	seen := make(map[string]bool, len(rows))
	findings := make([]mcpserver.Finding, 0, len(rows))
	refs := make([]string, 0, len(rows))
	for _, item := range rows {
		f, err := mcpBrokerRecord(tool, item)
		if err != nil || seen[f.FindingID] {
			return mcpCallResponse{}, errMCPBrokerInventory
		}
		seen[f.FindingID] = true
		findings = append(findings, f)
		refs = append(refs, f.FindingID)
	}
	text := fmt.Sprintf("%d records on this page", len(rows))
	if len(rows) == 1 {
		text = "1 record on this page"
	}
	if truncated {
		text += ". The listing reached its limit. Older or additional records may be missing."
	}
	out := mcpResult(tool, text, refs, findings)
	complete := !truncated
	out.Sufficient = &complete
	out.Truncated = truncated
	return out, nil
}

// Decode only the fields needed for inventory. A grant ID links to the
// incident review. A checkout ID identifies the request, never its credential.
func mcpBrokerRecord(tool string, raw json.RawMessage) (mcpserver.Finding, error) {
	var row struct {
		ID           string     `json:"id"`
		TargetType   string     `json:"target_type"`
		TargetID     string     `json:"target_id"`
		Source       string     `json:"source"`
		Enabled      *bool      `json:"enabled"`
		RegisteredAt *time.Time `json:"registered_at"`
		DisabledAt   *time.Time `json:"disabled_at"`
		RequestID    string     `json:"request_id"`
		Status       string     `json:"status"`
		RevealedAt   time.Time  `json:"revealed_at"`
		ExpiresAt    time.Time  `json:"expires_at"`
		EndedAt      *time.Time `json:"ended_at"`
		Emergency    bool       `json:"emergency"`
		SessionID    string     `json:"session_id"`
		OpenedAt     time.Time  `json:"opened_at"`
		Review       struct {
			Status     string     `json:"status"`
			Outcome    string     `json:"outcome"`
			ReviewedAt *time.Time `json:"reviewed_at"`
		} `json:"review"`
	}
	if json.Unmarshal(raw, &row) != nil {
		return mcpserver.Finding{}, errMCPBrokerInventory
	}
	id := row.TargetID
	if tool == mcpPAMTargets {
		id = row.ID
	}
	if !mcpBrokerTargetLabel(id) || !mcpBrokerTargetLabel(row.TargetType) {
		return mcpserver.Finding{}, errMCPBrokerInventory
	}
	attrs := map[string]string{"target_type": row.TargetType, "target_id": id}
	switch tool {
	case mcpPAMTargets:
		if row.Enabled == nil || (row.Source != "tenant" && row.Source != "operator") || row.Source == "tenant" && (row.RegisteredAt == nil || row.RegisteredAt.IsZero()) || *row.Enabled != (row.DisabledAt == nil) {
			return mcpserver.Finding{}, errMCPBrokerInventory
		}
		attrs["enabled"] = strconv.FormatBool(*row.Enabled)
		attrs["source"] = row.Source
		attrs["registered_at"] = mcpRotationTime(row.RegisteredAt)
		attrs["disabled_at"] = mcpRotationTime(row.DisabledAt)
		var at time.Time
		if row.RegisteredAt != nil {
			at = *row.RegisteredAt
		}
		state := "enabled"
		if row.DisabledAt != nil {
			if row.DisabledAt.IsZero() || row.DisabledAt.Before(at) {
				return mcpserver.Finding{}, errMCPBrokerInventory
			}
			at = *row.DisabledAt
			state = "disabled"
		}
		return mcpInventoryRecord("pam_target", row.TargetType+":"+id, "pam_targets", "Privileged access target is "+state+".", at, attrs), nil
	case mcpPAMCheckouts:
		if !validUUIDText(row.RequestID) || row.RevealedAt.IsZero() || !row.ExpiresAt.After(row.RevealedAt) {
			return mcpserver.Finding{}, errMCPBrokerInventory
		}
		switch row.Status {
		case "revealed":
			if row.EndedAt != nil {
				return mcpserver.Finding{}, errMCPBrokerInventory
			}
		case "checked_in", "expired":
			if row.EndedAt == nil || row.EndedAt.Before(row.RevealedAt) {
				return mcpserver.Finding{}, errMCPBrokerInventory
			}
		default:
			return mcpserver.Finding{}, errMCPBrokerInventory
		}
		attrs["request_id"] = row.RequestID
		attrs["checkout_status"] = row.Status
		attrs["emergency"] = strconv.FormatBool(row.Emergency)
		attrs["expires_at"] = mcpRotationTime(&row.ExpiresAt)
		attrs["ended_at"] = mcpRotationTime(row.EndedAt)
		return mcpInventoryRecord("pam_checkout", row.RequestID, "pam_checkouts", "Recorded checkout status is "+row.Status+".", row.RevealedAt, attrs), nil
	case mcpPAMEmergency:
		review := row.Review
		if !validUUIDText(row.SessionID) || row.OpenedAt.IsZero() || !row.ExpiresAt.After(row.OpenedAt) {
			return mcpserver.Finding{}, errMCPBrokerInventory
		}
		switch review.Status {
		case "pending":
			if review.ReviewedAt != nil || review.Outcome != "" {
				return mcpserver.Finding{}, errMCPBrokerInventory
			}
		case "reviewed":
			if review.ReviewedAt == nil || review.ReviewedAt.Before(row.OpenedAt) || (review.Outcome != "justified" && review.Outcome != "unjustified") {
				return mcpserver.Finding{}, errMCPBrokerInventory
			}
		default:
			return mcpserver.Finding{}, errMCPBrokerInventory
		}
		attrs["session_id"] = row.SessionID
		attrs["review_status"] = review.Status
		attrs["review_outcome"] = review.Outcome
		attrs["reviewed_at"] = mcpRotationTime(review.ReviewedAt)
		attrs["expires_at"] = mcpRotationTime(&row.ExpiresAt)
		return mcpInventoryRecord("pam_emergency_grant", row.SessionID, "pam_emergency_grants", "Emergency grant review status is "+review.Status+".", row.OpenedAt, attrs), nil
	}
	return mcpserver.Finding{}, errMCPBrokerInventory
}

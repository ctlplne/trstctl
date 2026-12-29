// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

// These reads are available to owners:read. Keep private notes, source
// values, raw errors, authentication settings and personal contacts in REST.
func mcpOwnershipGap(raw json.RawMessage) (mcpserver.Finding, error) {
	var row UnownedIdentity
	if json.Unmarshal(raw, &row) != nil || row.IdentityID == "" || row.Status == "" || unownedReasonDetail(row.Reason) == "" {
		return mcpserver.Finding{}, errors.New("invalid ownership gap")
	}
	attrs := map[string]string{"ownership_gap": row.Reason, "status": row.Status}
	if row.OwnerID != "" {
		attrs["owner_id"] = row.OwnerID
	}
	if !strings.Contains(row.Name, "@") {
		attrs["name"] = row.Name
	}
	return mcpInventoryRecord("identity", row.IdentityID, "unowned_identities", "Identity "+row.IdentityID, time.Time{}, attrs), nil
}

func mcpOwnershipConflict(raw json.RawMessage) (mcpserver.Finding, error) {
	var row struct {
		ID       string `json:"id"`
		OwnerID  string `json:"owner_id"`
		Field    string `json:"field"`
		Attested *bool  `json:"current_attested"`
	}
	invalid := errors.New("invalid ownership conflict")
	if json.Unmarshal(raw, &row) != nil || row.ID == "" || row.OwnerID == "" || row.Attested == nil {
		return mcpserver.Finding{}, invalid
	}
	switch row.Field {
	case "application_id", "service", "business_unit", "environment":
	default:
		return mcpserver.Finding{}, invalid
	}
	attrs := map[string]string{"owner_id": row.OwnerID, "field": row.Field, "change_refused": strconv.FormatBool(*row.Attested)}
	return mcpInventoryRecord("ownership_conflict", row.ID, "ownership_conflicts", "Ownership conflict "+row.ID, time.Time{}, attrs), nil
}

func mcpOwnershipException(raw json.RawMessage) (mcpserver.Finding, error) {
	var row struct {
		ID         string     `json:"id"`
		IdentityID string     `json:"identity_id"`
		GrantedAt  time.Time  `json:"granted_at"`
		ExpiresAt  time.Time  `json:"expires_at"`
		RevokedAt  *time.Time `json:"revoked_at"`
		Active     *bool      `json:"active"`
	}
	if json.Unmarshal(raw, &row) != nil || row.ID == "" || row.IdentityID == "" || row.Active == nil || row.GrantedAt.IsZero() || !row.ExpiresAt.After(row.GrantedAt) || (*row.Active && row.RevokedAt != nil) {
		return mcpserver.Finding{}, errors.New("invalid ownership exception")
	}
	attrs := map[string]string{
		"identity_id": row.IdentityID, "active": strconv.FormatBool(*row.Active),
		"granted_at": row.GrantedAt.UTC().Format(time.RFC3339Nano), "expires_at": row.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	if row.RevokedAt != nil {
		attrs["revoked_at"] = row.RevokedAt.UTC().Format(time.RFC3339Nano)
	}
	return mcpInventoryRecord("ownership_exception", row.ID, "ownership_exceptions", "Ownership exception "+row.ID, row.GrantedAt, attrs), nil
}

func mcpCMDBSchedule(raw json.RawMessage) (mcpserver.Finding, error) {
	var s cmdbScheduleResponse
	if json.Unmarshal(raw, &s) != nil {
		return mcpserver.Finding{}, errors.New("invalid CMDB schedule")
	}
	switch s.CoverageStatus {
	case "not_configured", "not_started", "paused", "in_progress", "complete", "failed":
	default:
		return mcpserver.Finding{}, errors.New("invalid CMDB coverage")
	}
	attrs := map[string]string{
		"coverage_status": s.CoverageStatus,
		"configured":      strconv.FormatBool(s.Configured),
	}
	if s.Configured {
		attrs["enabled"] = strconv.FormatBool(s.Enabled)
		attrs["interval_seconds"] = strconv.Itoa(s.IntervalSeconds)
		attrs["coverage_complete"] = strconv.FormatBool(s.CoverageComplete)
		attrs["has_error"] = strconv.FormatBool(s.LastError != "")
		attrs["read_count"] = strconv.Itoa(s.ReadCount)
		attrs["changed_count"] = strconv.Itoa(s.ChangedCount)
		attrs["removed_count"] = strconv.Itoa(s.RemovedCount)
		attrs["pages_completed"] = strconv.Itoa(s.PagesCompleted)
		if s.ExpectedCount != nil {
			attrs["expected_count"] = strconv.Itoa(*s.ExpectedCount)
		}
		for key, value := range map[string]string{"last_run_at": s.LastRunAt, "last_attempt_at": s.LastAttemptAt, "sweep_started_at": s.SweepStartedAt} {
			if value == "" {
				continue
			}
			at, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return mcpserver.Finding{}, errors.New("invalid CMDB schedule time")
			}
			attrs[key] = at.UTC().Format(time.RFC3339)
		}
	}
	return mcpInventoryRecord("cmdb_schedule", "ownership", "cmdb_schedule", "Ownership synchronization schedule", time.Time{}, attrs), nil
}

func mcpExpiryCoverage(raw json.RawMessage) (mcpserver.Finding, error) {
	var row struct {
		Responder *string `json:"responder_id"`
		Revision  *string `json:"revision"`
	}
	if json.Unmarshal(raw, &row) != nil || row.Responder == nil || row.Revision == nil || (*row.Revision != "" && !validUUIDText(*row.Revision)) || (*row.Responder != "" && (!validUUIDText(*row.Responder) || *row.Revision == "")) {
		return mcpserver.Finding{}, errors.New("invalid interim expiry coverage")
	}
	attrs := map[string]string{"configured": strconv.FormatBool(*row.Responder != "")}
	if *row.Responder != "" {
		attrs["responder_id"] = *row.Responder
	}
	if *row.Revision != "" {
		attrs["revision"] = *row.Revision
	}
	return mcpInventoryRecord("expiry_coverage", "unassigned", "expiry_coverage", "Interim expiry responsibility for unassigned certificates", time.Time{}, attrs), nil
}

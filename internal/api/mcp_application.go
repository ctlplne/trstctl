// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

// An application review has at most store.MaxApplicationBackends members.
// Keep each observation attached to its exact target. Names, endpoint
// addresses, agent identities and private configuration stay out of MCP.
func mcpApplicationResult(tool string, raw []byte) (mcpCallResponse, error) {
	var v identityApplicationView
	if json.Unmarshal(raw, &v) != nil {
		return mcpCallResponse{}, errors.New("invalid application record")
	}
	summary, err := mcpApplicationFinding(v)
	if err != nil {
		return mcpCallResponse{}, err
	}
	rows := []mcpserver.Finding{summary}
	refs := slices.Clone(summary.EvidenceIDs)
	if b := v.BackendVerification; b != nil {
		seen := make(map[string]bool, len(b.Backends))
		for _, member := range b.Backends {
			if !validUUIDText(member.TargetID) || seen[member.TargetID] {
				return mcpCallResponse{}, errors.New("invalid reviewed target")
			}
			seen[member.TargetID] = true
			switch member.State {
			case "verified", "previous", "missing", "stale", "unreachable", "different", "unconfirmed", "superseded", "address_changed", "revision_changed", "invalid", "conflict", "unknown":
			default:
				return mcpCallResponse{}, errors.New("invalid server reading")
			}
			attrs := map[string]string{"backend_id": member.TargetID, "server_state": member.State}
			var at time.Time
			if member.CheckedAt != nil {
				at = member.CheckedAt.UTC()
				attrs["observed_at"] = at.Format(time.RFC3339Nano)
			}
			if member.ObservedFingerprint != "" {
				if !mcpPublicFingerprint(member.ObservedFingerprint) {
					return mcpCallResponse{}, errors.New("invalid server fingerprint")
				}
				attrs["observed_fingerprint"] = member.ObservedFingerprint
			}
			record := mcpInventoryRecord("application_backend", v.Identity.ID+":"+member.TargetID, "identity_application", "Reviewed server "+member.TargetID, at, attrs)
			rows = append(rows, record)
			refs = append(refs, record.EvidenceIDs...)
		}
	}
	result := mcpResult(tool, summary.Summary, refs, rows)
	// This answers a read. Verification remains a separate, time-bound state.
	complete := true
	result.Sufficient = &complete
	return result, nil
}

// Read only the sections the application handler actually returned. A missing
// owner or renewal plan may be hidden by permissions. The embedded history
// arrays are only the newest window, never totals.
func mcpApplicationFinding(v identityApplicationView) (mcpserver.Finding, error) {
	invalid := errors.New("invalid application record")
	if !validUUIDText(v.Identity.ID) || !slices.Contains(inventoryStates(), v.InventoryState) {
		return mcpserver.Finding{}, invalid
	}
	attrs := map[string]string{"identity_id": v.Identity.ID, "inventory_state": v.InventoryState}
	switch v.Issuer.Source {
	case store.PlatformIssuerSource:
		if v.Issuer.ID != store.PlatformIssuerID {
			return mcpserver.Finding{}, invalid
		}
	case "private", "external":
		if v.Issuer.ID == "" || len(v.Issuer.ID) > 256 || strings.ContainsAny(v.Issuer.ID, "@\r\n\t") {
			return mcpserver.Finding{}, invalid
		}
	default:
		return mcpserver.Finding{}, invalid
	}
	attrs["issuer_source"] = v.Issuer.Source
	attrs["issuer_id"] = v.Issuer.ID
	if owner := v.Owner; owner != nil {
		if !validUUIDText(owner.ID) || owner.ID != v.Identity.OwnerID {
			return mcpserver.Finding{}, invalid
		}
		attrs["owner_id"] = owner.ID
	}
	if d := v.Destination; d != nil {
		if !validUUIDText(d.TargetID) {
			return mcpserver.Finding{}, invalid
		}
		attrs["target_id"] = d.TargetID
		attrs["target_enabled"] = strconv.FormatBool(d.Enabled)
	}
	if r := v.Renewal; r.Source != "" || len(r.Blockers) > 0 || r.NotAfter != nil || r.Due {
		if r.NextAction != applicationNextAction(v.Identity.Status, r, v.Identity.InstallRefusal) {
			return mcpserver.Finding{}, invalid
		}
		attrs["renewal_due"] = strconv.FormatBool(r.Due)
		attrs["next_action"] = r.NextAction
		attrs["blockers"] = strconv.Itoa(len(r.Blockers))
	}
	if leaf := v.Certificate; leaf != nil {
		if !validUUIDText(leaf.ID) || !mcpPublicFingerprint(leaf.Fingerprint) {
			return mcpserver.Finding{}, invalid
		}
		attrs["certificate_id"] = leaf.ID
		attrs["fingerprint"] = leaf.Fingerprint
		if leaf.NotAfter != nil {
			attrs["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	if s := v.Served; s != nil {
		if !mcpPublicFingerprint(s.Fingerprint) || !slices.Contains([]string{"local", "relay", "connector"}, s.Vantage) ||
			s.MatchesCurrent != (v.Certificate != nil && s.Fingerprint == v.Certificate.Fingerprint) {
			return mcpserver.Finding{}, invalid
		}
		attrs["observed_fingerprint"] = s.Fingerprint
		attrs["observed_from"] = s.Vantage
		attrs["matches_current"] = strconv.FormatBool(s.MatchesCurrent)
		if s.At != nil {
			attrs["observed_at"] = s.At.UTC().Format(time.RFC3339Nano)
		}
	}
	summary := "Application for identity " + v.Identity.ID + ". Check alert and approval history separately. Missing details may require additional permissions."
	if b := v.BackendVerification; b != nil {
		if !mcpApplicationCoverage(b, attrs) {
			return mcpserver.Finding{}, invalid
		}
		summary += fmt.Sprintf(" %d of %d reviewed servers verified.", b.Verified, b.Expected)
	}
	return mcpInventoryRecord("identity_application", v.Identity.ID, "identity_application", summary, v.Identity.CreatedAt, attrs), nil
}

func mcpPublicFingerprint(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// The backend goal can be the previous certificate during rollback.
// Never turn one matching listener or a delivery receipt into a fleet pass.
func mcpApplicationCoverage(b *cbom.ApplicationVerification, attrs map[string]string) bool {
	if b.AsOf.IsZero() || b.Expected > store.MaxApplicationBackends || b.Expected != len(b.Backends) || b.Direction != "replace" && b.Direction != "rollback" {
		return false
	}
	verified := 0
	for _, member := range b.Backends {
		if member.State == "verified" {
			if !strings.EqualFold(member.ObservedFingerprint, b.Fingerprint) || member.CheckedAt == nil {
				return false
			}
			verified++
		}
	}
	if verified != b.Verified {
		return false
	}
	if b.State == "unknown" {
		if verified != 0 {
			return false
		}
	} else {
		if b.Expected == 0 || !mcpPublicFingerprint(b.Fingerprint) {
			return false
		}
		state := "open"
		if verified == b.Expected {
			state = "verified"
			if b.Direction == "rollback" {
				state = "rolled_back"
			}
		}
		if b.State != state {
			return false
		}
		attrs["expected_fingerprint"] = b.Fingerprint
	}
	attrs["backend_state"] = b.State
	attrs["backend_direction"] = b.Direction
	attrs["backend_expected"] = strconv.Itoa(b.Expected)
	attrs["backend_verified"] = strconv.Itoa(b.Verified)
	attrs["backend_as_of"] = b.AsOf.UTC().Format(time.RFC3339Nano)
	return true
}

func mcpApplicationAlert(raw json.RawMessage) (mcpserver.Finding, error) {
	var n applicationAlert
	invalid := errors.New("invalid application alert")
	if json.Unmarshal(raw, &n) != nil || n.CreatedAt.IsZero() {
		return mcpserver.Finding{}, invalid
	}
	id, err := strconv.ParseInt(n.ID, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != n.ID {
		return mcpserver.Finding{}, invalid
	}
	status, err := parseNotificationStatus(n.Status)
	if err != nil || status == "" || status != n.Status {
		return mcpserver.Finding{}, invalid
	}
	attrs := map[string]string{"notification_id": n.ID, "kind": mcpNoticeKind(n.Kind), "status": status, "created_at": n.CreatedAt.UTC().Format(time.RFC3339Nano)}
	return mcpInventoryRecord("application_alert", n.ID, "identity_application_alerts", "Application notification "+n.ID, n.CreatedAt, attrs), nil
}

func mcpApplicationApproval(raw json.RawMessage) (mcpserver.Finding, error) {
	var a applicationApproval
	invalid := errors.New("invalid application approval")
	if json.Unmarshal(raw, &a) != nil || !validUUIDText(a.ID) || a.CreatedAt.IsZero() || a.ExpiresAt.IsZero() {
		return mcpserver.Finding{}, invalid
	}
	if perm, ok := approvalRecordPermission("identity", a.Action); !ok || perm != authz.CertsIssue {
		return mcpserver.Finding{}, invalid
	}
	switch a.Status {
	case store.ApprovalStatusPending, store.ApprovalStatusApproved, store.ApprovalStatusDenied, store.ApprovalStatusExpired, store.ApprovalStatusSuperseded, store.ApprovalStatusConsumed:
	default:
		return mcpserver.Finding{}, invalid
	}
	for _, field := range a.Changed {
		if !slices.Contains([]string{"profile", "destination", "issuer", "identity"}, field) {
			return mcpserver.Finding{}, invalid
		}
	}
	attrs := map[string]string{"approval_id": a.ID, "approval_action": a.Action, "approval_status": a.Status, "changed_fields": strings.Join(a.Changed, ", "), "created_at": a.CreatedAt.UTC().Format(time.RFC3339Nano), "expires_at": a.ExpiresAt.UTC().Format(time.RFC3339Nano)}
	return mcpInventoryRecord("application_approval", a.ID, "identity_application_approvals", "Application approval "+a.ID+" is "+a.Status, a.CreatedAt, attrs), nil
}

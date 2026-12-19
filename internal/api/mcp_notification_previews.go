// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// A preview answers a specific question. Bind the response to the selectors
// the caller supplied, without reflecting private selectors into the result.
func (v mcpInventoryView) result(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	if v.scoped != nil {
		return v.scoped(tool, req, body)
	}
	if v.preview == nil {
		return mcpInventoryResult(tool, body)
	}
	finding, err := v.preview(req, body)
	if err != nil {
		return mcpCallResponse{}, err
	}
	out := mcpResult(tool, finding.Summary, finding.EvidenceIDs, []mcpserver.Finding{finding})
	// A blocked draft or a missing route is a complete answer to a preview.
	complete := true
	out.Sufficient = &complete
	return out, nil
}

func validMCPRouteSelector(key, value string) bool {
	switch key {
	case "workspace":
		return supportedNotificationWorkspace(value)
	case "asset_ref", "owner_ref":
		kind, id, ok := strings.Cut(value, "/")
		return ok && strings.TrimSpace(kind) != "" && strings.TrimSpace(id) != "" && (key == "asset_ref" || kind == "owner")
	case "severity":
		_, err := normalizeNotificationSeverity(value)
		return err == nil && value != ""
	}
	return false
}

func mcpEffectiveRoute(req mcpCallRequest, raw json.RawMessage) (mcpserver.Finding, error) {
	invalid := errors.New("invalid notification route preview")
	severity, err := normalizeNotificationSeverity(req.Query["severity"])
	var response struct {
		Matched   *notificationRoutingPolicyResponse `json:"matched_policy"`
		Effective []string                           `json:"effective_channels"`
		Missing   []string                           `json:"missing_channels"`
		Ready     *bool                              `json:"delivery_ready"`
	}
	if err != nil || json.Unmarshal(raw, &response) != nil || response.Ready == nil || response.Effective == nil || response.Missing == nil {
		return mcpserver.Finding{}, invalid
	}
	selected, ok := mcpRouteChannels(response.Effective)
	missing, valid := mcpRouteChannels(response.Missing)
	if !ok || !valid || *response.Ready != (selected != "" && missing == "") {
		return mcpserver.Finding{}, invalid
	}
	for _, id := range response.Missing {
		if !slices.Contains(response.Effective, id) {
			return mcpserver.Finding{}, invalid
		}
	}
	attrs := map[string]string{"matched": strconv.FormatBool(response.Matched != nil), "severity": severity, "effective_channels": selected, "missing_channels": missing, "delivery_ready": strconv.FormatBool(*response.Ready)}
	id := "unmatched"
	summary := "No automatic rule matched. Check server fallback and delivery receipts."
	if p := response.Matched; p != nil {
		route := notify.RoutingPolicy{ChannelsBySeverity: p.ChannelsBySeverity, DefaultChannels: p.DefaultChannels}
		if !mcpRouteMatrix(make(map[string]string), p.DefaultChannels, p.ChannelsBySeverity) || !mcpRouteMatch(p, req.Query) || !slices.Equal(route.EffectiveAlertChannels(severity), response.Effective) {
			return mcpserver.Finding{}, invalid
		}
		id = p.ID
		attrs["routing_policy_id"] = p.ID
		attrs["scope_kind"] = p.ScopeKind
		attrs["updated_at"] = p.UpdatedAt.UTC().Format(time.RFC3339Nano)
		switch {
		case selected == "":
			summary = "The matched rule selects no destination for " + severity + " alerts. Check server fallback and delivery receipts."
		case missing != "":
			summary = "Unavailable destinations for " + severity + " alerts include " + missing + ". Check configuration before relying on this route."
		default:
			summary = "Configured destinations for " + severity + " alerts include " + selected + ". Check receipts to confirm delivery."
		}
	} else if selected != "" {
		return mcpserver.Finding{}, invalid
	}
	return mcpInventoryRecord("notification_routing_preview", id+":"+severity, "notification-routing-preview", summary, time.Now(), attrs), nil
}

func mcpRouteMatch(p *notificationRoutingPolicyResponse, q map[string]string) bool {
	if !validMCPRouteID(p.ID) || p.UpdatedAt.IsZero() {
		return false
	}
	switch p.ScopeKind {
	case "global":
		return p.ScopeRef == ""
	case "workspace":
		return p.ScopeRef != "" && p.ScopeRef == q["workspace"]
	case "asset", "owner":
		return p.ScopeRef != "" && p.ScopeRef == q[p.ScopeKind+"_ref"]
	}
	return false
}

// The fingerprint identifies the same normalized request as the REST review.
// Never forward rule names, addresses, scope references, or server prose.
func mcpRouteDraft(_ mcpCallRequest, raw json.RawMessage) (mcpserver.Finding, error) {
	var plan notificationRoutingPolicyPreviewResponse
	invalid := errors.New("invalid notification routing draft preview")
	if json.Unmarshal(raw, &plan) != nil || plan.Operation != "save_notification_routing_policy" || !plan.EffectFree || plan.PreviewWrites == nil || plan.PreviewExternalEffects == nil || len(plan.PreviewWrites) != 0 || len(plan.PreviewExternalEffects) != 0 || plan.ConfiguredChannels == nil || plan.DefaultChannels == nil || plan.MissingChannels == nil || plan.DigestInterval <= 0 {
		return mcpserver.Finding{}, invalid
	}
	switch plan.ScopeKind {
	case "manual", "global", "owner", "workspace", "asset":
	default:
		return mcpserver.Finding{}, invalid
	}
	fingerprint, ok := strings.CutPrefix(plan.RequestFingerprint, "sha256:")
	reviewed := store.NotificationRoutingPolicy{Name: plan.Name, ScopeKind: plan.ScopeKind, ScopeRef: plan.ScopeRef, OwnerRef: plan.OwnerRef, OwnerEmail: plan.OwnerEmail, DigestInterval: plan.DigestInterval, DigestTimezone: plan.DigestTimezone, DefaultChannels: plan.DefaultChannels, ChannelsBySeverity: plan.ChannelsBySeverity}
	expected, err := notificationRoutingPolicyFingerprint(reviewed)
	if !ok || err != nil || fingerprint != expected {
		return mcpserver.Finding{}, invalid
	}
	var unavailable []string
	for _, name := range notificationRoutingPolicyChannels(reviewed) {
		if !slices.Contains(plan.ConfiguredChannels, name) {
			unavailable = append(unavailable, name)
		}
	}
	if !slices.Equal(plan.MissingChannels, unavailable) {
		return mcpserver.Finding{}, invalid
	}
	attrs := map[string]string{"scope_kind": plan.ScopeKind, "fingerprint": fingerprint, "save_ready": strconv.FormatBool(plan.Ready), "effect_free": "true", "digest_interval_seconds": strconv.Itoa(plan.DigestInterval)}
	if !mcpRouteMatrix(attrs, plan.DefaultChannels, plan.ChannelsBySeverity) {
		return mcpserver.Finding{}, invalid
	}
	missing, ok := mcpRouteChannels(plan.MissingChannels)
	if !ok || plan.Ready != (len(plan.Blockers) == 0) || plan.Ready != (missing == "") {
		return mcpserver.Finding{}, invalid
	}
	attrs["missing_channels"] = missing
	summary := "The draft is ready to save. No rule was saved and no alert was sent."
	if !plan.Ready {
		summary = "Configure or enable " + missing + " before saving. No rule was saved and no alert was sent."
	}
	return mcpInventoryRecord("notification_routing_draft", fingerprint[:20], "notification-routing-policies/preview", summary, time.Now(), attrs), nil
}

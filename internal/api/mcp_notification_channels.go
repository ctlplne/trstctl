// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/notify"
)

// A process can register a destination under an arbitrary local name.
// Use a stable reference to join its route and catalog entry without
// echoing that name into an answer, citation or finding identifier.
func mcpNotificationChannelRef(id string) string {
	if notificationChannelFamilySupported(id) {
		return canonicalNotificationChannelID(id)
	}
	return "custom-" + crypto.SHA256Hex([]byte(id))[:20]
}

func mcpNotificationChannel(raw json.RawMessage) (mcpserver.Finding, error) {
	var c struct {
		ID         string `json:"id"`
		Source     string `json:"source"`
		Configured *bool  `json:"configured"`
		Enabled    *bool  `json:"enabled"`
		Endpoint   bool   `json:"endpoint_configured"`
		Fallback   *bool  `json:"server_fallback_configured"`
	}
	if json.Unmarshal(raw, &c) != nil || c.ID == "" || canonicalNotificationChannelID(c.ID) != c.ID || c.Enabled == nil || c.Configured == nil || (c.Source != "process" && c.Source != "tenant") {
		return mcpserver.Finding{}, errors.New("invalid notification channel")
	}
	ref := mcpNotificationChannelRef(c.ID)
	attrs := map[string]string{"channel_source": c.Source, "configured": strconv.FormatBool(*c.Configured), "enabled": strconv.FormatBool(*c.Enabled)}
	if ref == c.ID {
		attrs["channel_id"] = ref
	} else {
		attrs["channel_ref"] = ref
	}
	if c.Source == "tenant" {
		attrs["endpoint_configured"] = strconv.FormatBool(c.Endpoint)
		if c.Fallback != nil {
			attrs["server_fallback_configured"] = strconv.FormatBool(*c.Fallback)
		}
	}
	return mcpInventoryRecord("notification_channel", ref, "notification-channels", "Notification channel "+ref, time.Time{}, attrs), nil
}

// Use the same severity precedence as the delivery worker, including low and informational fallback.
// The presence of a rule or configured destination is not a delivery receipt.
func mcpNotificationPolicy(raw json.RawMessage) (mcpserver.Finding, error) {
	var p notificationRoutingPolicyResponse
	invalid := errors.New("invalid notification routing policy")
	if json.Unmarshal(raw, &p) != nil || p.UpdatedAt.IsZero() || p.DigestInterval <= 0 {
		return mcpserver.Finding{}, invalid
	}
	if id, err := guuid.Parse(p.ID); err != nil || id == guuid.Nil || id.String() != p.ID {
		return mcpserver.Finding{}, invalid
	}
	switch p.ScopeKind {
	case "manual", "global", "owner", "asset", "workspace":
	default:
		return mcpserver.Finding{}, invalid
	}
	attrs := map[string]string{"routing_policy_id": p.ID, "scope_kind": p.ScopeKind, "route_owner_set": strconv.FormatBool(strings.TrimSpace(p.OwnerRef) != ""), "route_contact_set": strconv.FormatBool(strings.TrimSpace(p.OwnerEmail) != ""), "digest_interval_seconds": strconv.Itoa(p.DigestInterval), "updated_at": p.UpdatedAt.UTC().Format(time.RFC3339Nano)}
	add := func(key string, channels []string) bool {
		refs := make([]string, 0, len(channels))
		for _, id := range channels {
			if id == "" || canonicalNotificationChannelID(id) != id {
				return false
			}
			refs = append(refs, mcpNotificationChannelRef(id))
		}
		if len(refs) > 0 {
			attrs[key+"_channels"] = strings.Join(refs, ", ")
		}
		return true
	}
	if !add("default", p.DefaultChannels) || len(p.DefaultChannels)+len(p.ChannelsBySeverity) == 0 {
		return mcpserver.Finding{}, invalid
	}
	for severity, channels := range p.ChannelsBySeverity {
		normalized, err := normalizeNotificationSeverity(severity)
		if err != nil || normalized != severity || len(channels) == 0 || !add(severity, channels) {
			return mcpserver.Finding{}, invalid
		}
	}
	route := notify.RoutingPolicy{ChannelsBySeverity: p.ChannelsBySeverity, DefaultChannels: p.DefaultChannels}
	for _, level := range []string{notify.AlertSeverityLow, notify.AlertSeverityInformational, notify.AlertSeverityWarning, notify.AlertSeverityCritical} {
		if !add(level, route.EffectiveAlertChannels(level)) {
			return mcpserver.Finding{}, invalid
		}
	}
	return mcpInventoryRecord("notification_routing_policy", p.ID, "notification-routing-policies", "Routing policy "+p.ID, p.UpdatedAt, attrs), nil
}

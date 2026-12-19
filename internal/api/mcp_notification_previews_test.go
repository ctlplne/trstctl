// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestMCPRoutePreviewRejectsMismatchedOrIncompleteResponses(t *testing.T) {
	const rule = `{"id":"437dc2f9-1749-4487-a672-ba0b8a68c141","updated_at":"2026-12-18T00:00:00Z","scope_kind":"workspace","scope_ref":"certificate-lifecycle","default_channels":["email"],"channels_by_severity":{"warning":["slack"]}}`
	const raw = `{"matched_policy":` + rule + `,"effective_channels":["slack"],"missing_channels":["slack"],"delivery_ready":false}`
	req := mcpCallRequest{Query: map[string]string{"workspace": "certificate-lifecycle", "severity": "warning"}}
	got, err := mcpEffectiveRoute(req, []byte(raw))
	if err != nil || got.Attributes["missing_channels"] != "slack" || got.Attributes["delivery_ready"] != "false" || got.Attributes["severity"] != "warning" {
		t.Fatalf("missing selected destination: %v", err)
	}
	for _, bad := range []string{"{}", "null", strings.Replace(raw, "false", "true", 1), strings.Replace(raw, "certificate-lifecycle", "trust-operations", 1), strings.Replace(raw, `"delivery_ready"`, `"missing_state"`, 1), strings.Replace(raw, `"missing_channels":["slack"]`, `"missing_channels":["email"]`, 1), strings.Replace(raw, `"effective_channels":["slack"]`, `"effective_channels":["email","slack"]`, 1), strings.Replace(raw, "warning", "low-key", 1), strings.Replace(raw, rule, "null", 1)} {
		if _, err := mcpEffectiveRoute(req, []byte(bad)); err == nil {
			t.Error("preview accepted inconsistent routing evidence")
		}
	}
	for _, q := range []map[string]string{{"owner_ref": "alpha"}, {"owner_ref": "owner/"}, {"asset_ref": "/"}, {"asset_ref": "identity/"}, {"workspace": "typo"}, {"severity": ""}} {
		if _, err := mcpInventoryViews["rest_preview_notification_routing"].query(mcpCallRequest{Query: q}); err == nil {
			t.Error("invalid selector silently broadened the read")
		}
	}
}

func TestMCPRoutePreviewBindsDraftAndWithholdsCustomChannel(t *testing.T) {
	const id = "private-test-receiver"
	policy := store.NotificationRoutingPolicy{Name: "private-name", ScopeKind: "manual", DefaultChannels: []string{}, ChannelsBySeverity: map[string][]string{"critical": {id}}, DigestInterval: 86400, DigestTimezone: "UTC"}
	digest, err := notificationRoutingPolicyFingerprint(policy)
	if err != nil {
		t.Fatal(err)
	}
	plan := notificationRoutingPolicyPreviewResponse{Name: policy.Name, ScopeKind: policy.ScopeKind, DefaultChannels: policy.DefaultChannels, ChannelsBySeverity: policy.ChannelsBySeverity, DigestInterval: policy.DigestInterval, DigestTimezone: policy.DigestTimezone, RequestFingerprint: "sha256:" + digest, Operation: "save_notification_routing_policy", EffectFree: true, MissingChannels: []string{id}, ConfiguredChannels: []string{}, Blockers: []string{"private-blocker"}, PreviewWrites: []string{}, PreviewExternalEffects: []string{}}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	got, err := mcpRouteDraft(mcpCallRequest{}, raw)
	if err != nil || got.Attributes["critical_channels"] != mcpNotificationChannelRef(id) || got.Attributes["missing_channels"] != mcpNotificationChannelRef(id) || got.Attributes["save_ready"] != "false" || got.Attributes["fingerprint"] != digest {
		t.Fatalf("masked draft did not match: %v", err)
	}
	data, _ := json.Marshal(got)
	if strings.Contains(string(data), "private-") {
		t.Fatal("private draft content in findings")
	}
	for _, change := range []func(*notificationRoutingPolicyPreviewResponse){
		func(p *notificationRoutingPolicyPreviewResponse) { p.PreviewWrites = []string{"write"} },
		func(p *notificationRoutingPolicyPreviewResponse) { p.PreviewExternalEffects = nil },
		func(p *notificationRoutingPolicyPreviewResponse) { p.Name = "different" },
		func(p *notificationRoutingPolicyPreviewResponse) { p.MissingChannels = []string{"slack"} },
		func(p *notificationRoutingPolicyPreviewResponse) { p.ConfiguredChannels = []string{id} },
		func(p *notificationRoutingPolicyPreviewResponse) { p.Ready = true },
	} {
		bad := plan
		change(&bad)
		raw, _ := json.Marshal(bad)
		if _, err := mcpRouteDraft(mcpCallRequest{}, raw); err == nil {
			t.Error("accepted an altered draft or false readiness")
		}
	}
}

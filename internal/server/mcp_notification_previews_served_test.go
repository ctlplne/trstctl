// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestServedMCPRoutePreviewsMatchRenewalDispatch(t *testing.T) {
	mail := &namedFlakyNotificationChannel{name: "email"}
	chat := &namedFlakyNotificationChannel{name: "slack"}
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 60; d.NotificationChannels = []notify.Notifier{mail, chat} })
	const other = "22222222-2222-4222-8222-222222222229"
	registerServedTenantID(t, h, other, "second")
	reader := seedScopedToken(t, h.store, h.tenant, "notifications:read")
	writer := seedScopedToken(t, h.store, h.tenant, "notifications:write")
	neighbor := seedScopedToken(t, h.store, other, "notifications:read")
	const effective = "rest_preview_notification_routing"
	const draft = "rest_preview_notification_routing_policy"
	const rules = "/api/v1/notification-routing-policies"
	call := func(t *testing.T, token, tool string, args map[string]any, want int) map[string]string {
		t.Helper()
		code, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, args)
		if code != want {
			t.Fatalf("%s HTTP %d want %d", tool, code, want)
		}
		for _, omit := range []string{"private-", "@example.test", "owner_email", "scope_ref", "endpoint_url", "credential_ref"} {
			if bytes.Contains(raw, []byte(omit)) {
				t.Fatalf("%s exposed a private field", tool)
			}
		}
		if want != 200 {
			if bytes.Contains(raw, []byte("routing_policy_id")) || bytes.Contains(raw, []byte("effective_channels")) {
				t.Fatal("failed preview returned records")
			}
			return nil
		}
		var result mcpToolResult
		if json.Unmarshal(raw, &result) != nil || result.Tool != tool || result.Sufficient == nil || !*result.Sufficient || len(result.Findings) != 1 || result.Findings[0].Kind == "rest_response" || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 {
			t.Fatalf("%s did not return one schema-valid preview", tool)
		}
		return result.Findings[0].Attributes
	}
	policy := func(scope, ref, channel string) map[string]any {
		return map[string]any{"name": "private-route-" + scope, "scope_kind": scope, "scope_ref": ref, "owner_ref": "owner/private-team", "owner_email": "private-recipient@example.test", "channels_by_severity": map[string][]string{"warning": {channel}}, "default_channels": []string{"email"}}
	}
	asset := policy("asset", "identity/private-payments", "slack")
	active := map[string]any{"query": map[string]string{"severity": "warning", "asset_ref": "identity/private-payments", "owner_ref": "owner/private-team", "workspace": "certificate-lifecycle"}}
	t.Run("restricted", func(t *testing.T) {
		call(t, writer, effective, active, 403)
		call(t, reader, draft, map[string]any{"body": asset}, 403)
	})
	t.Run("reject silent widening", func(t *testing.T) {
		for _, field := range []string{"filter", "severty", "owner", "asset"} {
			call(t, reader, effective, map[string]any{"query": map[string]string{field: "unknown"}}, 400)
		}
		call(t, reader, effective, map[string]any{"subject": "warning"}, 400)
		call(t, reader, effective, map[string]any{"body": asset}, 400)
		call(t, reader, effective, map[string]any{"query": map[string]string{"severity": "typo"}}, 400)
		call(t, writer, draft, map[string]any{"body": asset, "query": map[string]string{"severity": "warning"}}, 400)
		call(t, writer, draft, map[string]any{}, 400)
	})
	t.Run("draft", func(t *testing.T) {
		for _, d := range []struct {
			body                     map[string]any
			ready, missing, selected string
		}{{asset, "true", "", "slack"}, {policy("asset", "identity/private-payments", "pagerduty"), "false", "pagerduty", "pagerduty"}} {
			status, raw := secretsReq(t, h, http.MethodPost, rules+"/preview", writer, d.body)
			var plan struct {
				Fingerprint string `json:"request_fingerprint"`
			}
			if status != 200 || json.Unmarshal(raw, &plan) != nil || len(plan.Fingerprint) != 71 {
				t.Fatalf("REST draft HTTP %d", status)
			}
			a := call(t, writer, draft, map[string]any{"body": d.body}, 200)
			if a["save_ready"] != d.ready || a["missing_channels"] != d.missing || a["warning_channels"] != d.selected || a["default_channels"] != "email" || a["effect_free"] != "true" || "sha256:"+a["fingerprint"] != plan.Fingerprint {
				t.Fatal("draft summary differs from the reviewed request")
			}
		}
	})
	status, raw := secretsReq(t, h, http.MethodGet, rules, reader, nil)
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	if status != 200 || json.Unmarshal(raw, &list) != nil || list.Items == nil || len(list.Items) != 0 {
		t.Fatal("preview saved a rule")
	}
	ids := map[string]string{}
	for _, p := range []map[string]any{policy("global", "", "email"), policy("workspace", "certificate-lifecycle", "slack"), policy("owner", "owner/private-team", "email"), asset} {
		scope := p["scope_kind"].(string)
		code, raw := secretsReqKey(t, h, http.MethodPost, rules, writer, "route-test-"+scope, p)
		var saved struct {
			ID string `json:"id"`
		}
		if code != 201 || json.Unmarshal(raw, &saved) != nil || saved.ID == "" {
			t.Fatalf("create %s HTTP %d", scope, code)
		}
		ids[scope] = saved.ID
	}
	t.Run("tenant", func(t *testing.T) {
		miss := call(t, neighbor, effective, active, 200)
		if miss["matched"] != "false" || miss["delivery_ready"] != "false" || miss["routing_policy_id"] != "" || miss["effective_channels"] != "" {
			t.Fatal("foreign routing evidence or assumed fallback")
		}
	})
	t.Run("precedence", func(t *testing.T) {
		q := map[string]string{"severity": "warning"}
		for _, scope := range []string{"global", "workspace", "owner", "asset"} {
			want := "email"
			switch scope {
			case "workspace":
				q["workspace"] = "certificate-lifecycle"
				want = "slack"
			case "owner":
				q["owner_ref"] = "owner/private-team"
			case "asset":
				q["asset_ref"] = "identity/private-payments"
				want = "slack"
			}
			a := call(t, reader, effective, map[string]any{"query": q}, 200)
			if a["scope_kind"] != scope || a["routing_policy_id"] != ids[scope] || a["matched"] != "true" || a["effective_channels"] != want || a["severity"] != "warning" || a["delivery_ready"] != "true" || a["missing_channels"] != "" {
				t.Fatalf("%s preview disagrees with expected destination", scope)
			}
		}
	})
	if mail.deliveries() != 0 || chat.deliveries() != 0 {
		t.Fatal("preview sent a notification")
	}
	// Send a real queued renewal alert and check the recipient and its durable receipt.
	alert, _ := json.Marshal(notify.Alert{Kind: notify.KindRenewalFailed, TenantID: h.tenant, OwnerID: "private-team", IdentityID: "private-payments", CertificateID: "private-previous", Severity: notify.AlertSeverityWarning})
	var id int64
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		var err error
		id, err = h.srv.outbox.Enqueue(t.Context(), tx, orchestrator.Entry{TenantID: h.tenant, Destination: notify.DestinationRenewalFailure, IdempotencyKey: "dispatch-after-preview", Payload: alert})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if mail.deliveries() != 0 || chat.deliveries() != 1 {
		t.Fatal("dispatcher did not use the predicted destination exactly once")
	}
	status, raw = secretsReq(t, h, http.MethodGet, fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(h.tenant, id)), reader, nil)
	var receipt struct {
		Deliveries []struct {
			Channel string `json:"channel"`
			ID      string `json:"routing_policy_id"`
		} `json:"deliveries"`
	}
	if status != 200 || json.Unmarshal(raw, &receipt) != nil || len(receipt.Deliveries) != 1 || receipt.Deliveries[0].ID != ids["asset"] || receipt.Deliveries[0].Channel != "slack" || !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing receipt for selected asset route or missing audit event")
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	call(t, reader, effective, active, 503)
	call(t, writer, draft, map[string]any{"body": asset}, 503)
}

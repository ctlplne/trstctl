// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

func TestApprovalSettingAndSecretDelivery(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		label := "host-default"
		if enforce {
			label = "host-requires-approval"
		}
		t.Run(label, func(t *testing.T) {
			ctx := context.Background()
			receiver := newSignedWebhookReceiver(t, []byte("receiver-shared-signing-key"))
			registry, minter, err := secretSyncTargetsFromConfig(ctx, []config.SecretSyncTargetConfig{{
				TenantID: servedTestTenant, ID: "deploy-hook", Type: "webhook", Endpoint: receiver.server.URL,
				AllowInsecureLoopback: true,
				SigningKeyRef:         writeServedCredentialFile(t, "webhook-signing-key", "receiver-shared-signing-key"),
				BodyTemplate:          `{"secret":{"name":"${key}","value":"${value}"},"delivery":"${delivery_id}","at":${timestamp}}`,
			}}, nil, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(minter.Close)

			h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
				d.TenantSecretSyncTargets = registry
				d.RequireApproval = enforce
				d.RequiredApprovals = 2
			})
			admin := seedScopedTokenSubject(t, h.store, h.tenant, "service-owner", "*")
			writer := seedScopedTokenSubject(t, h.store, h.tenant, "coordinator", "secrets:read", "secrets:write")
			change := func(method, path, who, key string, data any, want int) {
				t.Helper()
				code, body := secretsReqKey(t, h, method, path, who, key, data)
				defer secret.Wipe(body)
				if code != want {
					t.Fatalf("step %s HTTP %d, want %d", key, code, want)
				}
			}
			const policy = "/api/v1/tenant/single-operator"
			const base = "/api/v1/secrets/store"
			const name = "qa/report"
			const item = base + "/" + name
			change(http.MethodPut, policy, admin, "others", map[string]any{"enabled": false}, 200)
			status, data := secretsReq(t, h, http.MethodGet, policy, admin, nil)
			var settings struct {
				Configured     bool
				Enabled        bool
				RequiresReview *bool `json:"secret_change_approval_required"`
			}
			err = json.Unmarshal(data, &settings)
			secret.Wipe(data)
			if err != nil || status != 200 || !settings.Configured || settings.Enabled {
				t.Fatal("setup did not persist Me and others")
			}
			if settings.RequiresReview == nil || *settings.RequiresReview != enforce {
				t.Fatal("setup does not show the effective secret change approval requirement")
			}
			status, data = secretsReq(t, h, http.MethodGet, base, writer, nil)
			var metadata struct {
				RequiresReview *bool `json:"secret_change_approval_required"`
			}
			err = json.Unmarshal(data, &metadata)
			secret.Wipe(data)
			if err != nil || status != 200 || metadata.RequiresReview == nil || *metadata.RequiresReview != enforce {
				t.Fatal("the secret writer did not receive the host requirement from inventory")
			}
			status, data = secretSharePreviewRequest(t, h, writer, 300)
			var preview struct {
				Recorder bool  `json:"sensitive_change_approval_configured"`
				Required *bool `json:"secret_change_approval_required"`
			}
			err = json.Unmarshal(data, &preview)
			secret.Wipe(data)
			if err != nil || status != 200 || !preview.Recorder || preview.Required == nil || *preview.Required != enforce {
				t.Fatal("share review confused recorder availability with enforcement")
			}
			check := func(expected int) {
				t.Helper()
				row, e := h.store.GetSecret(ctx, h.tenant, name)
				if e != nil || row.Version != expected {
					t.Fatalf("expected secret v%d, version mismatch", expected)
				}
			}
			change(http.MethodPost, base, writer, "new", map[string]any{"name": name, "value": "synthetic-first"}, 201)
			check(1)
			rotate := func(want int) {
				t.Helper()
				change(http.MethodPut, item, writer, "replace", map[string]any{"value": "synthetic-replacement"}, want)
			}
			if enforce {
				rotate(403)
				check(1)
				rows, e := h.store.ListOperationApprovals(ctx, h.tenant, "", 20)
				if e != nil || len(rows) != 1 {
					t.Fatal("exactly one review expected")
				}
				a := rows[0]
				if a.ResourceID != "secret:"+name || a.TargetVersion != 1 || a.Action != "rotate" || a.RequiredApprovals != 2 {
					t.Fatal("wrong review scope")
				}
				approve := func(who, key string, want int) {
					t.Helper()
					change(http.MethodPost, base+"/approvals/"+name, who, key, map[string]any{"action": a.Action, "request_id": a.ID, "intent_digest": a.IntentDigest}, want)
				}
				approve(writer, "requester", 403)
				approve(seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-one", "secrets:write"), "first", 200)
				rotate(403)
				check(1)
				approve(seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-two", "secrets:write"), "second", 200)
				rotate(200)
				spent, e := h.store.GetOperationApproval(ctx, h.tenant, a.ID)
				if e != nil || spent.Status != store.ApprovalStatusConsumed || spent.ConsumedEventID == "" {
					t.Fatal("approval did not bind event")
				}
				target, found, e := h.log.EventByID(ctx, spent.ConsumedEventID)
				if e != nil || !found || target.Actor == nil || target.Actor.Subject != "coordinator" {
					t.Fatal("spent request not traceable to operator")
				}
				t.Log("host enabled: original version until two independent reviews, consumed against the requester's event")
			} else {
				rotate(200)
				rows, e := h.store.ListOperationApprovals(ctx, h.tenant, "", 20)
				if e != nil || len(rows) != 0 {
					t.Fatal("unexpected approval result")
				}
				t.Log("host default: Me and others persisted, PUT immediately changed the secret, no approval request")
			}
			rotate(200)
			check(2)
			change(http.MethodPost, "/api/v1/secrets/syncs", writer, "deliver", map[string]any{"name": name, "target": "deploy-hook", "remote_key": "QA_RESULT"}, 200)
			job := drainSecretSyncUntil(t, h, currentSecretSyncJobIDForTest(t, h.store, h.tenant, "deliver"), store.SecretSyncJobDelivered, 3)
			receiver.mu.Lock()
			defer receiver.mu.Unlock()
			if job.SecretVersion != 2 || job.Status != store.SecretSyncJobDelivered || len(receiver.accepted) != 1 || receiver.refused != 0 {
				t.Fatal("expected one accepted v2")
			}
			var result struct {
				Secret struct {
					Name  string
					Value json.RawMessage
				}
			}
			defer func() { secret.Wipe(result.Secret.Value) }()
			if json.Unmarshal(receiver.accepted[0], &result) != nil || result.Secret.Name != "QA_RESULT" || !bytes.Equal(result.Secret.Value, []byte(`"synthetic-replacement"`)) {
				t.Fatal("wrong delivered version")
			}
			t.Log("retry preserved v2 and the signed receiver applied the intended replacement once")
		})
	}
}

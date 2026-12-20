// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMCPSecretProjectPlanResults(t *testing.T) {
	const private = "private-plan-input"
	const project = "private-project"
	const restore = "rest_preview_secret_restore"
	const promotion = "rest_preview_secret_promotion"
	digest := strings.Repeat("b", 64)
	at := time.Date(2026, 4, 20, 12, 0, 0, 0, time.FixedZone("source", -3600))
	encode := func(v any) json.RawMessage {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	r := mcpCallRequest{PathParams: map[string]string{"project": project}, Body: encode(secretRestoreRequest{Environment: "training", Folder: private, At: at})}
	p := mcpCallRequest{Subject: project, Body: encode(secretPromotionRequest{From: "stage", To: "prod", Folder: private})}
	rp := secretRestorePlan{Project: project, Environment: "training", Folder: private, At: at.UTC(), PlanDigest: digest, Changes: 2, Blocked: 1, Items: []secretRestoreItem{
		{Name: private, Action: secretRestoreRestore}, {Action: secretRestoreDeleted}, {Action: secretRestoreCreatedSince}, {Action: secretRestoreBlocked, Reason: private}, {Action: secretRestoreUnchanged},
	}}
	pp := secretPromotionPlan{Project: project, From: "stage", To: "prod", Folder: private, PlanDigest: digest, Changes: 2, Items: []secretPromotionItem{
		{Action: secretPromotionCreate, OwnerName: private}, {Action: secretPromotionUpdate, References: []string{private}}, {Action: secretPromotionUnchanged},
	}, Kept: []string{private}}
	for _, tc := range []struct {
		tool   string
		args   mcpCallRequest
		plan   any
		counts map[string]string
	}{
		{restore, r, rp, map[string]string{"restore": "1", "restore_deleted": "1", "created_since": "1", "unchanged": "1", "changes": "2", "blocked": "1"}},
		{promotion, p, pp, map[string]string{"create": "1", "update": "1", "unchanged": "1", "changes": "2", "blocked": "0", "target_only_listed": "1"}},
	} {
		view, ok := mcpInventoryViews[tc.tool]
		if !ok || view.usage == "" || view.preview == nil {
			t.Errorf("no reviewed result for %s", tc.tool)
			continue
		}
		if _, err := view.query(tc.args); err != nil {
			t.Fatal(err)
		}
		result, err := view.result(tc.tool, tc.args, encode(tc.plan))
		if err != nil || result.Sufficient == nil || !*result.Sufficient || len(result.Findings) != 1 {
			t.Fatal("no complete preview totals")
		}
		raw := encode(result)
		for _, hidden := range []string{private, project, digest, "training", "stage", "prod"} {
			if bytes.Contains(raw, []byte(hidden)) {
				t.Fatalf("%s exposed private data", tc.tool)
			}
		}
		if !strings.Contains(result.Text, "plan_digest") {
			t.Fatal("missing guidance on independent review")
		}
		for name, want := range tc.counts {
			if got := result.Findings[0].Attributes[name]; got != want {
				t.Errorf("%s %s = %q, expected %q", tc.tool, name, got, want)
			}
		}
		for _, bad := range []mcpCallRequest{
			{Subject: "other", PathParams: map[string]string{"project": project}, Body: tc.args.Body},
			{Subject: "not/a/project", Body: tc.args.Body},
			{Subject: project, Body: encode(map[string]string{"value": private})},
			{Subject: project, Body: tc.args.Body, Query: map[string]string{"scope": "all"}},
		} {
			if _, err := view.query(bad); err == nil {
				t.Error("accepted invalid selectors or body")
			}
		}
	}
	rejects := func(tool string, req mcpCallRequest, payload any) {
		t.Helper()
		if _, err := mcpInventoryViews[tool].result(tool, req, encode(payload)); err == nil {
			t.Error("accepted mismatched or malformed plan")
		}
	}
	rp.At = rp.At.Add(time.Second)
	rejects(restore, r, rp)
	rp.At = at
	rp.Blocked = 0
	rejects(restore, r, rp)
	rp.Blocked = 1
	rp.Items[2].Action = "unknown"
	rejects(restore, r, rp)
	pp.From = "other"
	rejects(promotion, p, pp)
	pp.From = "stage"
	pp.Project = "other"
	rejects(promotion, p, pp)
	pp.Project = project
	pp.Changes = 0
	rejects(promotion, p, pp)
	pp.Changes = 2
	pp.Kept = nil
	rejects(promotion, p, pp)
}

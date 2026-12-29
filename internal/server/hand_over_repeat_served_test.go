// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/idemgc"
)

// Two people let the sites go once. They are taken back. A week later one person
// sends the old command again: its approval was for the sites as they were.
func TestServedHandOverApprovalIsNotUsedAgainAfterTakeBack(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.RequireApproval, d.RequiredApprovals = true, 1 })
	ctx := context.WithoutCancel(t.Context())
	asker := seedScopedTokenSubject(t, h.store, h.tenant, "rita@example.test", "identities:read", "identities:write", "certs:revoke")
	second := seedScopedTokenSubject(t, h.store, h.tenant, "sam@example.test", "approvals:review", "certs:issue", "identities:read", "identities:write")
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "payments team", "payments-lead@example.test")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := siteInUse(t, h, owner.ID, "pay.example.test")
	command := map[string]any{"identity_ids": []string{id}, "handed_to": "Edge platform team"}
	send := func() (int, string) {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/hand-over", asker, "rita-hands-over", command)
		return status, string(raw)
	}
	if status, raw := send(); status != http.StatusForbidden {
		t.Fatalf("hand-over where two people decide = %d %s", status, raw)
	}
	_, raw := secretsReq(t, h, http.MethodGet, "/api/v1/approval-requests?status=pending", second, nil)
	var queue struct {
		Items []servedApprovalRef `json:"items"`
	}
	if err := json.Unmarshal(raw, &queue); err != nil || len(queue.Items) != 1 {
		t.Fatalf("queue = %s", raw)
	}
	if status, raw := secretsReq(t, h, http.MethodPost, "/api/v1/approval-requests/"+queue.Items[0].ID+"/approvals", second,
		map[string]any{"intent_digest": queue.Items[0].IntentDigest, "reason": "the site moves"}); status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, raw)
	}
	if status, raw := send(); status != http.StatusOK || !strings.Contains(raw, `"result":"handed_over"`) {
		t.Fatalf("approved hand-over = %d %s", status, raw)
	}
	if status, raw := secretsReq(t, h, http.MethodPost, "/api/v1/identities/take-back", second, map[string]any{"identity_ids": []string{id}}); status != http.StatusOK || !strings.Contains(string(raw), `"result":"taken_back"`) {
		t.Fatalf("take-back = %d %s", status, raw)
	}
	// Eight days pass: the served sweep forgets what the key answered.
	if _, err := h.store.SystemPool().Exec(ctx, `UPDATE idempotency_keys SET completed_at = completed_at - interval '8 days' WHERE completed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := idemgc.New(h.store, 0).Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	status, again := send()
	if status != http.StatusConflict || !strings.Contains(again, "new Idempotency-Key") {
		t.Errorf("after the take-back the old command = %d %s, want a refusal that says how to ask again", status, again)
	}
	identity, err := h.store.GetIdentity(ctx, h.tenant, id)
	if err != nil || identity.Status == "handed_over" {
		t.Errorf("the site was handed over again with the spent approval: %q, %v", identity.Status, err)
	}
}

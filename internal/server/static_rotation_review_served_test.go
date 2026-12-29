// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/store"
)

// With the review of secret changes on, a static rotation is reviewed once and before
// anything changes at the target: the account's password and the stored secret stay as they
// are while it waits, the command says that it waits, and the approval of a second person is
// used by the publication of the new version. A denial ends the rotation with nothing changed.
// The rotation that ends a check-out waits for nobody, because the password was shown.
func TestServedStaticRotationIsReviewedBeforeAnythingChanges(t *testing.T) {
	const secretName, account, first = "idp/okta-breakglass", "breakglass@corp.example", "initial-password-1!" // #nosec G101 -- fictitious account of a stand-in (CWE-798)
	ctx := context.Background()
	tenant := uuid.NewString()
	okta := infratest.StartOkta("okta-api-token-1")
	t.Cleanup(okta.Close)
	okta.AddUser(account, first, true)
	cfg := config.DynamicSecretProviderConfig{TenantID: tenant, ID: "okta-org", Type: "okta-user", AllowInsecureLoopback: true,
		MaxTTL: "1h", AllowStaticRotation: true, AllowedRoles: []string{secretName},
		RoleBindings: map[string]string{secretName: account}}
	cfg.Endpoint, cfg.APIKeyRef = okta.URL(), writeServedCredentialFile(t, "review-okta-token", "okta-api-token-1")
	registry, err := dynamicSecretProvidersFromConfig(ctx, []config.DynamicSecretProviderConfig{cfg}, nil, serverTestPrincipalKEK(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{tenant: registry.ForTenant(tenant)}
	})
	registerServedTenantID(t, h, tenant, "static rotation review")
	requester := seedScopedTokenSubject(t, h.store, tenant, "rotation-alice", "secrets:read", "secrets:write")
	approver := seedScopedTokenSubject(t, h.store, tenant, "rotation-bob", "secrets:read", "secrets:write", "approvals:write", "approvals:read")
	value, _ := json.Marshal(map[string]string{"username": account, "password": first})
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", requester, "review-seed",
		map[string]any{"name": secretName, "value": string(value)}); status != http.StatusCreated {
		t.Fatalf("seed: %d %s", status, body)
	}
	stored := func() (value string, version int) {
		t.Helper()
		var out struct {
			Value   string `json:"value"`
			Version int    `json:"version"`
		}
		if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/secrets/store/"+secretName, requester, nil); status != http.StatusOK || json.Unmarshal(body, &out) != nil {
			t.Fatalf("read secret: %d %s", status, body)
		}
		return out.Value, out.Version
	}
	type view struct {
		staticRotationCommandView
		LastFailureCause string `json:"last_failure_cause"`
		Error            string `json:"error"`
	}
	until := func(commandID, what string, done func(view) bool) view {
		t.Helper()
		var last view
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			staticRotationDueFor(t, h, tenant)
			h.srv.dispatchOnce(ctx)
			status, body := secretsReq(t, h, http.MethodGet, "/api/v1/secrets/rotations/"+commandID, requester, nil)
			last = view{}
			if status != http.StatusOK || json.Unmarshal(body, &last) != nil {
				t.Fatalf("read rotation: %d %s", status, body)
			}
			if done(last) {
				return last
			}
		}
		t.Fatalf("%s: %+v", what, last)
		return last
	}
	rotate := func(key string) string {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/rotations", requester, key,
			map[string]any{"provider": "okta-org", "key": secretName, "old_ref": account, "acknowledge_single_phase": true})
		var queued struct {
			CommandID string `json:"command_id"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &queued) != nil || queued.CommandID == "" {
			t.Fatalf("queue: %d %s", status, body)
		}
		return queued.CommandID
	}
	allReviews := func(status string) []store.OperationApprovalRequest {
		t.Helper()
		all, err := h.store.ListOperationApprovals(ctx, tenant, status, 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []store.OperationApprovalRequest
		for _, item := range all {
			if item.ResourceID == "secret:"+secretName && item.Action == "rotate" {
				out = append(out, item)
			}
		}
		return out
	}
	// reviews are the rotations' own: a person's change asks for its own.
	reviews := func(status string) []store.OperationApprovalRequest {
		t.Helper()
		var out []store.OperationApprovalRequest
		for _, item := range allReviews(status) {
			if slices.Contains(item.EvidenceRefs, "surface:static-rotation") {
				out = append(out, item)
			}
		}
		return out
	}
	waiting := func(v view) bool { return v.Phase == "queued" && v.LastFailureCause == "awaiting_approval" }

	commandID := rotate("review-rotate")
	until(commandID, "the rotation does not say that it waits for a review", waiting)
	if got, version := stored(); string(okta.Password(account)) != first || version != 1 || !strings.Contains(got, first) {
		t.Fatalf("something changed before the review: account changed=%v, secret version %d", string(okta.Password(account)) != first, version)
	}
	open := reviews(store.ApprovalStatusPending)
	if len(open) != 1 || open[0].Requester != "rotation-alice" || open[0].Reason != "rotate the credential that this secret holds at provider okta-org" {
		t.Fatalf("want one review, asked by the person who queued the rotation, that names the provider: %+v", open)
	}
	// The same person's change of the same secret is another command with its own review: it
	// waits beside the rotation's and does not end it.
	if status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/secrets/store/"+secretName, requester, "review-put",
		map[string]any{"value": string(value) + " "}); status != http.StatusForbidden || !strings.Contains(string(body), "secret_approval_required") {
		t.Fatalf("a person's change asked for no review: %d %s", status, body)
	}
	if both := allReviews(store.ApprovalStatusPending); len(both) != 2 {
		t.Fatalf("want the rotation's review and the change's review side by side, got %+v", both)
	}
	until(commandID, "the rotation lost its review to the person's change", waiting)
	if kept := allReviews(store.ApprovalStatusSuperseded); len(kept) != 0 {
		t.Fatalf("a review was superseded by a different command: %+v", kept)
	}
	// The person's change is not wanted: its reviewer denies it, and the rotation, which waited
	// beside it, goes on.
	var change store.OperationApprovalRequest
	for _, item := range allReviews(store.ApprovalStatusPending) {
		if item.ID != open[0].ID {
			change = item
		}
	}
	// A third command for the secret says for which request it has to wait. It used to say that
	// its own, new key belonged to another command.
	if status, body := secretsReqKey(t, h, http.MethodDelete, "/api/v1/secrets/store/"+secretName, requester, "review-delete", nil); status != http.StatusConflict ||
		!strings.Contains(string(body), "request "+change.ID) || strings.Contains(string(body), "Idempotency-Key") {
		t.Fatalf("a delete that meets the waiting change: %d %s; want it to name request %s", status, body, change.ID)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+change.ID+"/denials", approver, "review-deny-change",
		map[string]any{"intent_digest": change.IntentDigest, "reason": "not this change"}); status != http.StatusOK {
		t.Fatalf("deny the change: %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/secrets/store/"+secretName, requester, "review-put",
		map[string]any{"value": string(value) + " "}); status != http.StatusForbidden {
		t.Fatalf("the denied change was not refused: %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store/approvals/"+secretName, approver, "review-approve",
		map[string]any{"action": "rotate", "request_id": open[0].ID, "intent_digest": open[0].IntentDigest}); status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, body)
	}
	until(commandID, "the approved rotation did not finish", func(v view) bool { return v.Phase == "completed" })
	second := string(okta.Password(account))
	if got, version := stored(); second == first || version != 2 || !strings.Contains(got, second) {
		t.Fatalf("the approved rotation left account and secret apart: account changed=%v, secret version %d", second != first, version)
	}
	if used := reviews(store.ApprovalStatusConsumed); len(used) != 1 || used[0].ID != open[0].ID {
		t.Fatalf("the publication did not use the review of the rotation: %+v", used)
	}

	denied := rotate("review-denied")
	until(denied, "the second rotation does not wait", waiting)
	open = reviews(store.ApprovalStatusPending)
	if len(open) != 1 {
		t.Fatalf("want one review of the second rotation: %+v", open)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+open[0].ID+"/denials", approver, "review-deny",
		map[string]any{"intent_digest": open[0].IntentDigest, "reason": "not today"}); status != http.StatusOK {
		t.Fatalf("deny: %d %s", status, body)
	}
	ended := until(denied, "the denied rotation did not end", func(v view) bool { return v.Phase == "failed" })
	if !strings.Contains(ended.Error, "a reviewer denied this rotation; nothing was changed") {
		t.Fatalf("the denied rotation does not say so: %+v", ended)
	}
	if _, version := stored(); string(okta.Password(account)) != second || version != 2 || len(reviews(store.ApprovalStatusPending)) != 0 {
		t.Fatal("the denied rotation changed something or asked again")
	}

	returned, err := h.srv.api.QueueVaultedAccountRotation(ctx, tenant, "okta-org", secretName, "", uuid.NewString(), time.Now(), 2)
	if err != nil {
		t.Fatal(err)
	}
	until(returned, "the rotation that ends a check-out did not finish", func(v view) bool { return v.Phase == "completed" })
	if _, version := stored(); string(okta.Password(account)) == second || version != 3 || len(reviews(store.ApprovalStatusPending)) != 0 {
		t.Fatal("the rotation that ends a check-out waited for a review or changed nothing")
	}
}

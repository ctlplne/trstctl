// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// The two independent ways an administrator can request review must carry
// through to the operator's decision to end that certificate's validity.
func TestServedCertificateRevocationRequiresConfiguredIndependentReview(t *testing.T) {
	for _, mode := range []string{"deployment", "profile", "default"} {
		t.Run(mode, func(t *testing.T) {
			h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
				d.RequireApproval = mode == "deployment"
				d.RequiredApprovals = 2
				if mode == "default" {
					d.DefaultProfile = "governed-web"
				}
			})
			actor := seedScopedTokenSubject(t, h.store, h.tenant, "change-operator", "owners:write", "profiles:write", "identities:read", "identities:write", "certs:read", "certs:issue", "certs:revoke")
			first := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-1", "certs:issue", "profiles:read", "profiles:write")
			second := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-2", "certs:issue")
			owner := servedCreateID(t, h, actor, "profile-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "team-gateway"})
			identity := map[string]any{"kind": "x509_certificate", "name": "gateway.example.test", "owner_id": owner}
			if mode != "deployment" {
				st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", actor, "governed-web", map[string]any{"name": "governed-web", "spec": map[string]any{"requires_approval": true, "max_validity": "24h"}})
				var approval struct {
					ID string `json:"approval_id"`
				}
				if st != http.StatusAccepted || json.Unmarshal(body, &approval) != nil || approval.ID == "" {
					t.Fatalf("create governed profile returned %d", st)
				}
				if st, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles/approvals/"+approval.ID+"/approvals", first, "profile-review", map[string]string{"reason": "reviewed lifetime and approval policy"}); st != http.StatusOK {
					t.Fatalf("approve profile returned %d", st)
				}
				if mode == "profile" {
					identity["attributes"] = map[string]any{"profile_name": "governed-web", "profile_version": 1}
				}
			}
			id := servedCreateID(t, h, actor, "governed-leaf", "/api/v1/identities", identity)
			path := "/api/v1/identities/" + id + "/transitions"
			transition := func(state, reason string) int {
				code, _ := secretsReqKey(t, h, http.MethodPost, path, actor, "governed-"+state, map[string]string{"to": state, "reason": reason})
				return code
			}
			check := func(state string, n int) {
				t.Helper()
				current, err := h.store.GetIdentity(t.Context(), h.tenant, id)
				if err != nil || current.Status != state {
					t.Fatalf("identity status %q, expected %q, err=%v", current.Status, state, err)
				}
				if got := bulkRevocationOutboxCount(t, h); got != n {
					t.Fatalf("revocation outbox has %d intents, want %d", got, n)
				}
			}
			review := func(action, state, reason, from string) {
				t.Helper()
				if code := transition(state, reason); code != http.StatusForbidden {
					t.Fatalf("%s before review returned HTTP %d, want 403", action, code)
				}
				check(from, 0)
				pending := approvalForIdentityWithToken(t, h.ts, first, id, action)
				for i, reviewer := range []string{first, second} {
					if code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+pending.ID+"/approvals", reviewer, fmt.Sprintf("%s-independent-%d", action, i+1), map[string]string{"intent_digest": pending.IntentDigest}); code != http.StatusOK {
						t.Fatalf("%s reviewer %d returned %d", action, i+1, code)
					}
					if i == 0 {
						if code := transition(state, reason); code != http.StatusForbidden {
							t.Fatalf("%s after one vote returned HTTP %d, want 403", action, code)
						}
						check(from, 0)
					}
				}
				for range 2 {
					if code := transition(state, reason); code != http.StatusOK {
						t.Fatalf("%s after full approval returned HTTP %d", action, code)
					}
				}
				row, err := h.store.GetOperationApproval(t.Context(), h.tenant, pending.ID)
				if err != nil || row.Status != store.ApprovalStatusConsumed || row.Reason != reason || row.ApprovalCount != 2 {
					t.Fatalf("wrong %s receipt status=%s, votes=%d, err=%v", action, row.Status, row.ApprovalCount, err)
				}
			}
			review("issue", "issued", "activate lab gateway", "requested")
			if err := h.srv.Drain(t.Context()); err != nil {
				t.Fatal(err)
			}
			certs, err := h.store.ListCertificatesByIssuanceIdempotencyKey(t.Context(), h.tenant, "issue:transition:governed-issued")
			if err != nil || len(certs) != 1 || len(certs[0].CertificateDER) == 0 {
				t.Fatalf("expected one signed leaf, got %d, err=%v", len(certs), err)
			}
			check("issued", 0)
			const reason = "cessationOfOperation"
			for _, batch := range []struct{ path, field, value string }{
				{"identities", "identity_ids", id},
				{"certificates", "identity_ids", id},
				{"certificates", "certificate_ids", certs[0].ID},
			} {
				route := "/api/v1/" + batch.path + "/bulk-revoke"
				status, refusal := secretsReqKey(t, h, http.MethodPost, route, actor, "review-"+batch.path+"-"+batch.field, map[string]any{
					batch.field: []string{batch.value}, "reason": reason,
				})
				if status != http.StatusForbidden || !strings.Contains(string(refusal), "dual control") || !strings.Contains(string(refusal), "needs a second person") ||
					!strings.Contains(string(refusal), `"code":"certificate_approval_required"`) || !strings.Contains(string(refusal), `"approval_request_id":"`) {
					t.Fatalf("%s %s before review returned %d %s, want a refusal that names the approval request it waits for", batch.path, batch.field, status, refusal)
				}
				check("issued", 0)
				if n := exactRevocationOutboxCount(t, h); n != 0 {
					t.Fatalf("unapproved certificate batch submitted %d jobs", n)
				}
			}
			status, raw := secretsReq(t, h, http.MethodPost, path+"/preview", actor, map[string]any{"to": "revoked", "reason": reason})
			var plan struct {
				Prerequisites []string `json:"prerequisites"`
			}
			if status != http.StatusOK || json.Unmarshal(raw, &plan) != nil || !strings.Contains(strings.Join(plan.Prerequisites, " "), "independent approval") {
				t.Fatalf("preview did not explain the review step, status %d", status)
			}
			review("revoke", "revoked", reason, "issued")
			check("revoked", 1)
			if err := h.srv.Drain(t.Context()); err != nil {
				t.Fatal(err)
			}
			leaf, err := h.store.GetCertificate(t.Context(), h.tenant, certs[0].ID)
			if err != nil || leaf.Status != "revoked" {
				t.Fatalf("signed leaf status after review = %s, err=%v", leaf.Status, err)
			}
		})
	}
}

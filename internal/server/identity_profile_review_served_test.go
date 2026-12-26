// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/config"
)

// The profile of an identity asks for two reviewers before it is issued or revoked. Changing
// the identity to a profile without a review waits for the same two, so one person cannot
// remove the review and then revoke alone.
func TestChangingTheProfileOfAReviewedIdentityWaitsForTheSameReview(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.RequiredApprovals = 2 })
	actor := seedScopedTokenSubject(t, h.store, h.tenant, "change-operator", "owners:write", "profiles:write", "identities:read", "identities:write", "certs:read", "certs:issue", "certs:revoke", "access:read")
	first := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-1", "certs:issue", "profiles:read", "profiles:write", "access:read")
	second := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-2", "certs:issue", "access:read")
	owner := servedCreateID(t, h, actor, "profile-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "team-gateway"})
	st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", actor, "governed-web", map[string]any{"name": "governed-web", "spec": map[string]any{"requires_approval": true, "max_validity": "24h"}})
	var pendingRule struct {
		ID string `json:"approval_id"`
	}
	if st != http.StatusAccepted || json.Unmarshal(body, &pendingRule) != nil {
		t.Fatalf("create the governed rule = %d %s", st, body)
	}
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles/approvals/"+pendingRule.ID+"/approvals", first, "profile-review", map[string]string{"reason": "reviewed"}); st != http.StatusOK {
		t.Fatalf("approve the governed rule = %d %s", st, body)
	}
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", actor, "plain-web", map[string]any{"name": "plain-web", "spec": map[string]any{"max_validity": "24h"}}); st != http.StatusCreated {
		t.Fatalf("create the plain rule = %d %s", st, body)
	}
	id := servedCreateID(t, h, actor, "governed-leaf", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "gateway.example.test", "owner_id": owner,
		"attributes": map[string]any{"profile_name": "governed-web", "profile_version": 1}})
	transition := func(key, state, reason string) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", actor, key, map[string]string{"to": state, "reason": reason})
	}
	vote := func(requestID, digest, key string, reviewer string) {
		t.Helper()
		if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+requestID+"/approvals", reviewer, key, map[string]string{"intent_digest": digest}); st != http.StatusOK {
			t.Fatalf("vote = %d %s", st, body)
		}
	}
	if st, _ := transition("issue", "issued", "activate"); st != http.StatusForbidden {
		t.Fatalf("issuing before the review = %d, want 403", st)
	}
	pending := approvalForIdentityWithToken(t, h.ts, first, id, "issue")
	for i, reviewer := range []string{first, second} {
		vote(pending.ID, pending.IntentDigest, fmt.Sprintf("issue-vote-%d", i), reviewer)
	}
	if st, body := transition("issue", "issued", "activate"); st != http.StatusOK {
		t.Fatalf("issuing after two votes = %d %s", st, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}

	type waiting struct {
		Code     string `json:"code"`
		Request  string `json:"approval_request_id"`
		Digest   string `json:"intent_digest"`
		Required int    `json:"required_approvals"`
	}
	change := func(key, profile string, preview bool) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/profile", actor, key,
			map[string]any{"profile_name": profile, "reason": "shorter lifetimes", "preview": preview})
	}
	if st, body := change("look", "plain-web", true); st != http.StatusOK || !strings.Contains(string(body), `"change_approval_required":true`) {
		t.Fatalf("preview = %d %s", st, body)
	}
	ask := func(key, profile string) waiting {
		t.Helper()
		var out waiting
		st, body := change(key, profile, false)
		if st != http.StatusForbidden || json.Unmarshal(body, &out) != nil || out.Code != "identity_profile_approval_required" || out.Request == "" {
			t.Fatalf("change to %s alone = %d %s, want 403 with a request", profile, st, body)
		}
		return out
	}
	request := ask("rule-change", "plain-web")
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+request.Request+"/approvals", actor, "own-vote", map[string]string{"intent_digest": request.Digest}); st/100 == 2 {
		t.Fatalf("the requester approved their own change = %d %s", st, body)
	}
	if st, body := secretsReqKey(t, h, http.MethodGet, "/api/v1/approval-requests?status=pending", first, "", nil); st != http.StatusOK ||
		!strings.Contains(string(body), "governed-web") || !strings.Contains(string(body), "plain-web") || !strings.Contains(string(body), "shorter lifetimes") || !strings.Contains(string(body), id) {
		t.Fatalf("what the reviewer is shown = %d %s", st, body)
	}
	vote(request.Request, request.Digest, "change-vote-1", first)
	if again := ask("rule-change", "plain-web"); again.Request != request.Request {
		t.Fatalf("one of two votes: request %s, want still %s", again.Request, request.Request)
	}
	if st, body := transition("revoke-1", "revoked", "cessationOfOperation"); st != http.StatusForbidden {
		t.Fatalf("revoking alone while the change waits = %d %s", st, body)
	}
	vote(request.Request, request.Digest, "change-vote-2", second)
	if st, body := change("rule-change", "plain-web", false); st != http.StatusOK {
		t.Fatalf("change after two votes = %d %s", st, body)
	}

	// Back under the reviewed profile: the present one asks nobody, and the deployment does not.
	if st, body := change("back", "governed-web", false); st != http.StatusOK {
		t.Fatalf("back to the reviewed profile = %d %s", st, body)
	}
	// The same change once more asks again: the used approval does not count twice.
	if again := ask("rule-change-2", "plain-web"); again.Request == request.Request {
		t.Fatalf("the used request %s is offered again", again.Request)
	}
	if st, body := transition("revoke-2", "revoked", "cessationOfOperation"); st != http.StatusForbidden {
		t.Fatalf("revoking alone = %d %s", st, body)
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	identity, err := h.store.GetIdentity(t.Context(), h.tenant, id)
	if err != nil || !strings.Contains(string(identity.Attributes), "governed-web") {
		t.Fatalf("after a replay the identity is %s (%v)", identity.Attributes, err)
	}
}

// A new destination cannot do what the change of the profile may not: an identity that the
// deployment's default profile reviews cannot be put under a profile without review.
func TestAnEndpointBindingCannotDropTheReviewOfAnIdentity(t *testing.T) {
	dc, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dc.Close)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.DefaultProfile = "governed-web"
		d.ExternalCAs = []ExternalCA{{ID: "review-ca", Type: "digicert", Name: "Review CA",
			CA: digicert.New("review-ca", dc.URL(), []byte(dc.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))}}
	})
	actor := seedScopedTokenSubject(t, h.store, h.tenant, "binder", "owners:read", "owners:write", "profiles:write", "identities:read", "identities:write",
		"certs:read", "certs:issue", "connectors:read", "connectors:write", "secrets:read")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "rule-reviewer", "profiles:read", "profiles:write")
	owner := servedCreateID(t, h, actor, "owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "team-binding"})
	st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", actor, "governed", map[string]any{"name": "governed-web", "spec": map[string]any{"requires_approval": true, "max_validity": "24h"}})
	var pendingRule struct {
		ID string `json:"approval_id"`
	}
	if st != http.StatusAccepted || json.Unmarshal(body, &pendingRule) != nil {
		t.Fatalf("create the governed rule = %d %s", st, body)
	}
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles/approvals/"+pendingRule.ID+"/approvals", reviewer, "rule-review", map[string]string{"reason": "reviewed"}); st != http.StatusOK {
		t.Fatalf("approve the governed rule = %d %s", st, body)
	}
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", actor, "plain", map[string]any{"name": "plain-web", "spec": map[string]any{"max_validity": "24h"}}); st != http.StatusCreated {
		t.Fatalf("create the plain rule = %d %s", st, body)
	}
	const arn = "arn:aws:acm:us-east-1:123456789012:certificate/review-test"
	target := servedCreateID(t, h, actor, "target", "/api/v1/connectors/targets", map[string]any{"name": arn, "connector": "aws-acm",
		"config": map[string]any{"target": arn, "secret_access_key_ref": "secret://connectors/aws-acm/review-test"}})
	servedCreateID(t, h, actor, "identity", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "bound.example.test", "owner_id": owner})
	preview := func(profile string) (int, []byte) {
		request := map[string]any{"owner_id": owner, "identity_name": "bound.example.test", "target_id": target,
			"issuer": map[string]any{"source": "external", "id": "review-ca"}, "reason": "take over"}
		if profile != "" {
			request["profile_name"] = profile
		}
		return secretsReq(t, h, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", actor, request)
	}
	if st, body := preview("plain-web"); st != http.StatusConflict || !strings.Contains(string(body), "present profile of this identity asks for approval") {
		t.Fatalf("binding under a profile without review = %d %s", st, body)
	}
	if st, body := preview(""); st != http.StatusOK || !strings.Contains(string(body), `"approval_required":true`) {
		t.Fatalf("binding under the present profile = %d %s", st, body)
	}
}

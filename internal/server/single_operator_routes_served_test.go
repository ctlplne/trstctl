// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The refusal is JSON, so the quotes in the hint arrive escaped.
const singleOperatorHintText = `\"single_operator\": true`

// TestServedSingleOperatorIdentityRouteHonorsMark: the identity route that
// records an approval decision accepts the single_operator mark exactly as
// /approval-requests/{id}/approvals does, an unmarked self-approval names the
// option only while the tenant's mode is on, and an empty body is a 400 that
// names the missing field. An identity issued under a profile then deploys.
func TestServedSingleOperatorIdentityRouteHonorsMark(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 2
		d.EnablePolicyGate = true
	})
	const soloSubject = "solo-route@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")

	st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/owners", solo, "route-owner", map[string]any{"kind": "workload", "name": "route-payments"})
	if st != http.StatusCreated {
		t.Fatalf("create owner: %d %s", st, body)
	}
	var owner struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &owner); err != nil || owner.ID == "" {
		t.Fatalf("decode owner: %v %s", err, body)
	}
	if st, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", solo, "route-profile", map[string]any{
		"name": "route-tls", "spec": map[string]any{
			"allowed_key_algorithms": []string{"ECDSA", "RSA"}, "min_ecdsa_bits": 256, "min_rsa_bits": 2048,
			"allowed_ekus": []string{"serverAuth"}, "max_validity": "2160h",
		}}); st != http.StatusCreated {
		t.Fatalf("create profile: %d %s", st, body)
	}
	st, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities", solo, "route-identity", map[string]any{
		"kind": "x509_certificate", "name": "route.solo.example.test", "owner_id": owner.ID,
		"attributes": map[string]any{"profile_name": "route-tls"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create identity: %d %s", st, body)
	}
	var identity struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &identity); err != nil || identity.ID == "" {
		t.Fatalf("decode identity: %v %s", err, body)
	}
	if st, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", solo, "route-issue",
		map[string]any{"to": "issued", "reason": "single operator"}); st != http.StatusForbidden || !strings.Contains(string(body), "dual control") {
		t.Fatalf("governed transition attempt: %d %s (want 403 dual control)", st, body)
	}
	st, body = secretsReq(t, h, http.MethodGet, "/api/v1/approval-requests", solo, nil)
	var listed struct {
		Items []struct {
			ID           string `json:"id"`
			ResourceID   string `json:"resource_id"`
			IntentDigest string `json:"intent_digest"`
		} `json:"items"`
	}
	if st != http.StatusOK || json.Unmarshal(body, &listed) != nil {
		t.Fatalf("list approval requests: %d %s", st, body)
	}
	var requestID, digest string
	for _, it := range listed.Items {
		if it.ResourceID == identity.ID {
			requestID, digest = it.ID, it.IntentDigest
		}
	}
	if requestID == "" {
		t.Fatalf("no approval request for %s: %s", identity.ID, body)
	}
	identityApprove := func(key string, single bool) (int, string) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/approvals", solo, key,
			map[string]any{"action": "issue", "request_id": requestID, "intent_digest": digest, "single_operator": single})
		return st, string(body)
	}
	canonicalApprove := func(key string, payload map[string]any) (int, string) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+requestID+"/approvals", solo, key, payload)
		return st, string(body)
	}

	// Mode off: the refusal does not offer an option the tenant does not have.
	if st, body := identityApprove("route-off", false); st != http.StatusForbidden || !strings.Contains(body, "cannot approve their own request") ||
		strings.Contains(body, singleOperatorHintText) {
		t.Fatalf("own approval with the mode off: %d %s", st, body)
	}
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, soloSubject); err != nil {
		t.Fatalf("set single-operator mode: %v", err)
	}
	// Mode on: both routes tell a lone operator what to send.
	if st, body := identityApprove("route-on", false); st != http.StatusForbidden || !strings.Contains(body, singleOperatorHintText) {
		t.Fatalf("identity route, own approval with the mode on: %d %s; want the single_operator hint", st, body)
	}
	if st, body := canonicalApprove("route-on-canonical", map[string]any{"intent_digest": digest}); st != http.StatusForbidden || !strings.Contains(body, singleOperatorHintText) {
		t.Fatalf("canonical route, own approval with the mode on: %d %s; want the single_operator hint", st, body)
	}
	// An empty body names the missing field instead of answering 404.
	if st, body := canonicalApprove("route-empty", map[string]any{}); st != http.StatusBadRequest || !strings.Contains(body, "intent_digest") {
		t.Fatalf("empty approval body: %d %s; want 400 naming intent_digest", st, body)
	}
	// The mark on the identity route stands for the whole count.
	st2, raw := identityApprove("route-marked", true)
	var decided struct {
		Status string `json:"status"`
	}
	if st2 != http.StatusOK || json.Unmarshal([]byte(raw), &decided) != nil || decided.Status != "approved" {
		t.Fatalf("identity route with single_operator: %d %s; want 200 approved", st2, raw)
	}
	var sole bool
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT sole_operator FROM operation_approval_decisions WHERE tenant_id = $1 AND request_id = $2`,
		h.tenant, requestID).Scan(&sole); err != nil || !sole {
		t.Fatalf("recorded decision: sole_operator=%v err=%v", sole, err)
	}
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", solo, "route-issue",
		map[string]any{"to": "issued", "reason": "single operator"}); st != http.StatusOK {
		t.Fatalf("issue after the marked approval: %d %s", st, body)
	}
	// Approval authorizes a request. It cannot supply the certificate.
	// Run the real issuance worker before testing profile-bound deployment.
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("complete the approved issuance: %v", err)
	}
	if cert, ok, err := h.store.LatestActiveIdentityCertificate(t.Context(), h.tenant, identity.ID); err != nil || !ok || len(cert.CertificatePEM) == 0 {
		t.Fatalf("approved issuance missing public certificate: found=%t err=%v", ok, err)
	}
	// The identity carries its profile, so deployment is judged against it.
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", solo, "route-deploy",
		map[string]any{"to": "deployed"}); st != http.StatusOK {
		t.Fatalf("deploy a profile-issued identity: %d %s; want 200", st, body)
	}
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", solo, "route-renew",
		map[string]any{"to": "renewing"}); st == http.StatusConflict || strings.Contains(string(body), "bound certificate profile") {
		t.Fatalf("renew after deployment: %d %s", st, body)
	}
}

// TestServedAccessChangeSelfApprovalNamesTheProblem: an unmarked self-approval
// of an access change says it is a self-approval, and names the
// single_operator option only while the tenant's mode is on.
func TestServedAccessChangeSelfApprovalNamesTheProblem(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const soloSubject = "solo-refusal@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")
	const id = "59000000-0000-4000-8000-000000000001"
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/requests", solo, "refusal-open", map[string]any{
		"id": id, "requested_action": "grant", "nhi_id": "github-app:refusal", "nhi_kind": "oauth_app",
		"resource": "github:org/refusal", "entitlement": "repo:contents:write", "change_ref": "github:solo/repo#2",
		"reason": "self approval text", "required_approvals": 2,
	}); st != http.StatusCreated {
		t.Fatalf("open access request: %d %s", st, body)
	}
	decide := func(key string) (int, string) {
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/requests/"+id+"/decisions", solo, key,
			map[string]any{"decision": "approved"})
		return st, string(body)
	}
	st, body := decide("refusal-off")
	if st != http.StatusForbidden || !strings.Contains(body, "cannot approve their own request") ||
		strings.Contains(body, "does not match the authenticated subject") || strings.Contains(body, singleOperatorHintText) {
		t.Fatalf("self-approval with the mode off: %d %s", st, body)
	}
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, soloSubject); err != nil {
		t.Fatalf("set single-operator mode: %v", err)
	}
	if st, body := decide("refusal-on"); st != http.StatusForbidden || !strings.Contains(body, "cannot approve their own request") ||
		!strings.Contains(body, singleOperatorHintText) {
		t.Fatalf("self-approval with the mode on: %d %s; want the single_operator hint", st, body)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
)

// The approved request is v1. A separate reviewer accepting v2 changes the
// rule for new requests, not the permission already granted for this one.
func TestPreparedRequestCannotMintUnderAReplacementRule(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "rule-author", "owners:write", "profiles:write")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "requester", "certs:request", "certs:read")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "certs:issue", "certs:read", "certs:write", "identities:read", "identities:write", "profiles:write", "profiles:read")
	owner := servedCreateID(t, h, writer, "rollover-owner", "/api/v1/owners", map[string]any{"kind": "user", "name": "requester"})
	const subject = "service.example.test"
	csr := string(subjectCSR(t, subject))
	rule := func(ttl string) map[string]any {
		return map[string]any{"name": "service-web", "spec": map[string]any{"max_validity": ttl, "allowed_protocols": []string{"api"}}}
	}
	servedCreateID(t, h, writer, "initial", "/api/v1/profiles", rule("24h"))
	const requests = "/api/v1/issuance-requests"
	id := servedCreateID(t, h, requester, "request", requests, map[string]any{
		"subject": subject, "owner_id": owner, "profile": "service-web:1", "csr_pem": csr,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
	})
	path := requests + "/" + id
	pending := servedCreateID(t, h, requester, "pending", requests, map[string]any{
		"subject": subject, "owner_id": owner, "profile": "service-web:1", "csr_pem": csr,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
	})
	if code, raw := secretsReqKey(t, h, http.MethodPost, path+"/approve", reviewer, "approve", nil); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, raw)
	}
	status, raw := secretsReqKey(t, h, http.MethodPost, path+"/prepare", reviewer, "prepare", nil)
	var prepared struct{ Request servedRequest }
	if status != http.StatusOK || json.Unmarshal(raw, &prepared) != nil || prepared.Request.IdentityID == "" {
		t.Fatalf("prepare: %d %s", status, raw)
	}
	command := map[string]any{"to": "issued", "reason": "fulfill approved issuance request " + id, "subject_csr_pem": csr}
	transition := "/api/v1/identities/" + prepared.Request.IdentityID + "/transitions"
	status, raw = secretsReq(t, h, http.MethodPost, transition+"/preview", reviewer, command)
	if status != http.StatusOK || !bytes.Contains(raw, []byte(`"ready":true`)) {
		t.Fatalf("preview before profile change: %d %s", status, raw)
	}
	status, raw = secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", writer, "later", rule("72h"))
	if status != http.StatusAccepted {
		t.Fatalf("propose new rule: %d %s", status, raw)
	}
	approveServedProfileChange(t, h, reviewer, raw)
	for _, target := range []string{path, requests + "/" + pending} {
		status, raw = secretsReq(t, h, http.MethodGet, target, reviewer, nil)
		if status != http.StatusOK || !bytes.Contains(raw, []byte(`"profile_limited_ttl_seconds":86400`)) || !bytes.Contains(raw, []byte(`"profile_inactive":true`)) {
			t.Errorf("must identify the original 24h rule as inactive, got %d %s", status, raw)
		}
	}
	status, raw = secretsReqKey(t, h, http.MethodPost, requests+"/"+pending+"/approve", reviewer, "late-review", nil)
	if status != http.StatusConflict || !bytes.Contains(raw, []byte("new request")) {
		t.Errorf("stale pending approval: %d %s", status, raw)
	}
	status, raw = secretsReq(t, h, http.MethodGet, requests, reviewer, nil)
	if status != http.StatusOK || bytes.Count(raw, []byte(`"profile_limited_ttl_seconds":86400`)) != 2 || bytes.Count(raw, []byte(`"profile_inactive":true`)) != 2 {
		t.Fatalf("both requests must retain retired version 1: %d %s", status, raw)
	}
	status, raw = secretsReqKey(t, h, http.MethodPost, requests+"/"+pending+"/deny", reviewer, "decline", map[string]any{"reason": "Use the current rule"})
	if status != http.StatusOK || !bytes.Contains(raw, []byte(`"status":"denied"`)) || bytes.Contains(raw, []byte("ttl_seconds")) {
		t.Fatalf("reviewer should be able to reject the retired request: %d %s", status, raw)
	}
	before, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	status, raw = secretsReq(t, h, http.MethodPost, transition+"/preview", reviewer, command)
	if status != http.StatusConflict || !bytes.Contains(raw, []byte("new request")) {
		t.Errorf("preview did not refuse a stale request: %d %s", status, raw)
	}
	status, raw = secretsReqKey(t, h, http.MethodPost, transition, reviewer, orchestrator.IssuanceRequestIssueIdempotencyKey(id), command)
	if status != http.StatusConflict || !bytes.Contains(raw, []byte("new request")) {
		t.Errorf("issuance did not refuse a stale request: %d %s", status, raw)
	}
	status, raw = secretsReqKey(t, h, http.MethodPost, transition, reviewer, "different-key", command)
	if status != http.StatusConflict || !bytes.Contains(raw, []byte("new request")) {
		t.Errorf("prepared identity lost its policy binding with a different key: %d %s", status, raw)
	}
	// Exercise the transaction guard independently of the HTTP preflight.
	replacement, err := h.srv.orch.ProfileApprovalRequirementByName(t.Context(), h.tenant, "service-web")
	if err != nil || replacement.ProfileVersion != 2 {
		t.Fatalf("expected reviewed v2: %v", err)
	}
	err = h.srv.orch.TransitionWithSubjectCSR(t.Context(), h.tenant, prepared.Request.IdentityID, orchestrator.StateIssued,
		"fulfill approved issuance request "+id, orchestrator.IssuanceRequestIssueIdempotencyKey(id), csr, replacement.IssuanceBinding())
	if !errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
		t.Fatalf("signing transaction accepted the replacement revision: %v", err)
	}
	if after, err := h.log.LastSequence(t.Context()); err != nil || before != after {
		t.Errorf("stale command changed event head: %d -> %d, %v", before, after, err)
	}
	if n := servedOutboxDestinationCount(t, h, "ca.issue"); n != 0 {
		t.Fatalf("unexpected signing intent count %d", n)
	}
}

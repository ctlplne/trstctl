// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const revocationSetRequester = "revoker@example.test"

type revocationSetFixture struct {
	h         *servedHarness
	requester string
	reviewer  string
	ids       []string
}

// revocationSetBatch is a batch of three certificates that no identity manages:
// two the trstctl CA issued for an agent, and one imported from elsewhere whose
// issuing CA trstctl cannot revoke at.
func revocationSetBatch(t *testing.T, required int) revocationSetFixture {
	t.Helper()
	h, owner, body := servedPublicBrokerRevocationFixture(t, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = required
	})
	first := servedBrokerIssue(t, h, owner, "set-first", body, http.StatusCreated)
	second := servedBrokerIssue(t, h, owner, "set-second", body, http.StatusCreated)
	imported, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{
		Subject: "imported.example.test", Issuer: "CN=Other CA", Serial: "0a0b0c", Fingerprint: strings.Repeat("d", 64),
		Source: "import", Status: "active", NotAfter: ptr(time.Now().Add(24 * time.Hour)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return revocationSetFixture{
		h:         h,
		requester: seedScopedTokenSubject(t, h.store, h.tenant, revocationSetRequester, "identities:write", "certs:issue", "certs:read", "identities:read", string(authz.SecretsSessionSelf)),
		reviewer:  seedScopedTokenSubject(t, h.store, h.tenant, "second-person@example.test", "certs:issue", "identities:read"),
		ids:       []string{first.CertificateID, second.CertificateID, imported.ID},
	}
}

func ptr[T any](v T) *T { return &v }

func (f revocationSetFixture) revoke(t *testing.T, key string, ids []string) (int, []byte) {
	t.Helper()
	return secretsReqKey(t, f.h, http.MethodPost, "/api/v1/certificates/bulk-revoke", f.requester, key,
		map[string]any{"certificate_ids": ids, "reason": "keyCompromise"})
}

type revocationSetRefusal struct {
	Code            string `json:"code"`
	Detail          string `json:"detail"`
	ApprovalRequest string `json:"approval_request_id"`
	ApprovalStatus  string `json:"approval_status"`
	Count           int    `json:"certificate_count"`
}

func readRevocationSetRefusal(t *testing.T, status int, raw []byte) revocationSetRefusal {
	t.Helper()
	var refusal revocationSetRefusal
	if status != http.StatusForbidden || json.Unmarshal(raw, &refusal) != nil ||
		refusal.Code != "certificate_approval_required" || refusal.ApprovalRequest == "" || refusal.ApprovalStatus != "pending" {
		t.Fatalf("revocation of a set under two-person control = HTTP %d %s; want 403 certificate_approval_required with the pending request", status, raw)
	}
	return refusal
}

func (f revocationSetFixture) approve(t *testing.T, requestID string) {
	t.Helper()
	request, err := f.h.store.GetOperationApproval(t.Context(), f.h.tenant, requestID)
	if err != nil {
		t.Fatal(err)
	}
	status, raw := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/approval-requests/"+requestID+"/approvals", f.reviewer,
		"approve-"+requestID, map[string]any{"intent_digest": request.IntentDigest, "reason": "the key is lost"})
	if status != http.StatusOK {
		t.Fatalf("second person approves = HTTP %d %s", status, raw)
	}
}

func TestServedCertificateSetRevocationIsOneApprovalForOneExactSet(t *testing.T) {
	f := revocationSetBatch(t, 1)
	h := f.h

	status, raw := f.revoke(t, "set-command", f.ids)
	refusal := readRevocationSetRefusal(t, status, raw)
	if refusal.Count != 3 || !strings.Contains(refusal.Detail, "3 certificates") {
		t.Fatalf("refusal does not name the set: %s", raw)
	}
	if exactRevocationEventCount(t, h) != 0 || exactRevocationOutboxCount(t, h) != 0 {
		t.Fatal("a request that waits for a second person revoked something")
	}

	// The review names the number, the first certificates with serial and
	// issuing CA, the reason, and which endpoints still serve one.
	request, err := h.store.GetOperationApproval(t.Context(), h.tenant, refusal.ApprovalRequest)
	if err != nil {
		t.Fatal(err)
	}
	imported, _ := h.store.GetCertificate(t.Context(), h.tenant, f.ids[2])
	for _, want := range []string{"3 certificates", "imported.example.test", "serial 0a0b0c", "issued by CN=Other CA", "No endpoint serves"} {
		if !strings.Contains(request.ResourceName, want) {
			t.Fatalf("review %q does not say %q", request.ResourceName, want)
		}
	}
	if request.ResourceKind != projections.RevocationSetApprovalKind || request.Action != projections.RevocationSetActionCertificates ||
		request.Reason != "keyCompromise" || imported.Fingerprint == "" ||
		!containsString(request.EvidenceRefs, "member:"+f.ids[2]+":"+imported.Fingerprint) {
		t.Fatalf("approval request does not bind the set, the reason and each fingerprint: %+v", request)
	}

	// The requester's own approval does not count, and the same command still waits.
	status, raw = f.revoke(t, "set-command", f.ids)
	if got := readRevocationSetRefusal(t, status, raw); got.ApprovalRequest != refusal.ApprovalRequest {
		t.Fatalf("the same command opened another request: %s", raw)
	}
	f.approve(t, refusal.ApprovalRequest)

	// An approval covers exactly its set: a changed set asks again and revokes nothing.
	status, raw = f.revoke(t, "set-command-changed", f.ids[:2])
	if again := readRevocationSetRefusal(t, status, raw); again.ApprovalRequest == refusal.ApprovalRequest {
		t.Fatalf("a changed set reused the approval of another: %s", raw)
	}
	if exactRevocationEventCount(t, h) != 0 {
		t.Fatal("an approval of one set revoked another")
	}

	status, raw = f.revoke(t, "set-command", f.ids)
	if status != http.StatusOK || !bytes.Contains(raw, []byte(`"total_revoked":2`)) || !bytes.Contains(raw, []byte(`"total_failed":1`)) ||
		!bytes.Contains(raw, []byte(orchestrator.ErrCertificateRevocationUnsupported.Error())) {
		t.Fatalf("command after the approval = HTTP %d %s; want two revoked and the one its CA cannot revoke failed", status, raw)
	}
	consumed, err := h.store.GetOperationApproval(t.Context(), h.tenant, refusal.ApprovalRequest)
	if err != nil || consumed.Status != store.ApprovalStatusConsumed {
		t.Fatalf("approval after the command = %+v, %v; want consumed", consumed, err)
	}
	if exactRevocationEventCount(t, h) != 1 {
		t.Fatalf("the command recorded %d batches, want one", exactRevocationEventCount(t, h))
	}

	// A repeat with the same key answers with the same result and does nothing twice.
	again, replay := f.revoke(t, "set-command", f.ids)
	if again != http.StatusOK || !bytes.Equal(raw, replay) || exactRevocationEventCount(t, h) != 1 {
		t.Fatalf("repeat after the approval = HTTP %d %s; want the first result and one batch", again, replay)
	}
	// Another command for the same set needs an approval of its own.
	status, raw = f.revoke(t, "set-command-later", f.ids)
	if status != http.StatusForbidden || exactRevocationEventCount(t, h) != 1 {
		t.Fatalf("a spent approval authorized a second command: HTTP %d %s", status, raw)
	}
}

func TestServedCertificateSetRevocationKeepsEveryOtherRule(t *testing.T) {
	f := revocationSetBatch(t, 1)
	h := f.h

	// A token without certs:revoke is refused before anybody is asked.
	noRevoke := seedScopedTokenSubject(t, h.store, h.tenant, "reader@example.test", "identities:write", "certs:read")
	if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", noRevoke, "no-scope",
		map[string]any{"certificate_ids": f.ids, "reason": "keyCompromise"}); status != http.StatusForbidden || strings.Contains(string(raw), "approval_request_id") {
		t.Fatalf("revocation without certs:revoke = HTTP %d %s", status, raw)
	}
	// A selection by criteria cannot say what a second person approves.
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "criteria-owner", "lab@example.test")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "criteria.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.orch.Transition(t.Context(), h.tenant, identity.ID, orchestrator.StateIssued, "fixture issued"); err != nil {
		t.Fatal(err)
	}
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/bulk-revoke", f.requester, "by-criteria",
		map[string]any{"owner_id": owner.ID, "reason": "keyCompromise"})
	if status != http.StatusForbidden || strings.Contains(string(raw), "approval_request_id") || !strings.Contains(string(raw), "Name the identities or certificates") {
		t.Fatalf("selection by criteria = HTTP %d %s; want a refusal that says to name them and opens no request", status, raw)
	}

	// A withdrawn request says so, and the command asks anew under a new key.
	status, raw = f.revoke(t, "withdrawn", f.ids)
	refusal := readRevocationSetRefusal(t, status, raw)
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+refusal.ApprovalRequest+"/withdrawals", f.requester,
		"withdraw-set", map[string]any{}); status != http.StatusOK {
		t.Fatalf("withdraw = HTTP %d %s", status, body)
	}
	status, raw = f.revoke(t, "withdrawn", f.ids)
	if status != http.StatusForbidden || !strings.Contains(string(raw), "withdrawn by its requester") {
		t.Fatalf("withdrawn request = HTTP %d %s; want it said so", status, raw)
	}
	if exactRevocationEventCount(t, h) != 0 {
		t.Fatal("a withdrawn request revoked something")
	}
}

func TestServedCertificateSetRevocationOfTheOnlyOperator(t *testing.T) {
	f := revocationSetBatch(t, 2)
	h := f.h
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, revocationSetRequester); err != nil {
		t.Fatal(err)
	}
	status, raw := f.revoke(t, "solo-set", f.ids[:2])
	refusal := readRevocationSetRefusal(t, status, raw)
	request, err := h.store.GetOperationApproval(t.Context(), h.tenant, refusal.ApprovalRequest)
	if err != nil {
		t.Fatal(err)
	}
	if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+request.ID+"/approvals", f.requester, "solo-approve",
		map[string]any{"intent_digest": request.IntentDigest, "single_operator": true}); status != http.StatusOK {
		t.Fatalf("only operator approves their own set = HTTP %d %s", status, raw)
	}
	if status, raw := f.revoke(t, "solo-set", f.ids[:2]); status != http.StatusOK || !bytes.Contains(raw, []byte(`"total_revoked":2`)) {
		t.Fatalf("command after single-operator approval = HTTP %d %s", status, raw)
	}
}

func TestServedIdentitySetRevocationIsOneApprovalForOneExactSet(t *testing.T) {
	f := revocationSetBatch(t, 1)
	h := f.h
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "set-owner", "lab@example.test")
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 2)
	for _, name := range []string{"set-one.example.test", "set-two.example.test"} {
		identity, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, identity.ID)
	}
	issue := func(id string) {
		// The fixture's issuance is the lifecycle's own; two-person control applies to the revocation under test.
		if err := h.srv.orch.Transition(t.Context(), h.tenant, id, orchestrator.StateIssued, "fixture issued"); err != nil {
			t.Fatal(err)
		}
	}
	issue(ids[0])
	issue(ids[1])

	revoke := func(key string, set []string) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/bulk-revoke", f.requester, key,
			map[string]any{"ids": set, "reason": "keyCompromise"})
	}
	status, raw := revoke("identities-command", ids)
	refusal := readRevocationSetRefusal(t, status, raw)
	for _, id := range ids {
		if identity, err := h.store.GetIdentity(t.Context(), h.tenant, id); err != nil || identity.Status != string(orchestrator.StateIssued) {
			t.Fatalf("identity %s changed before the approval: %+v, %v", id, identity, err)
		}
	}
	f.approve(t, refusal.ApprovalRequest)
	if status, raw := revoke("identities-command-changed", ids[:1]); status != http.StatusForbidden {
		t.Fatalf("a changed set ran under the approval of another: HTTP %d %s", status, raw)
	}
	status, raw = revoke("identities-command", ids)
	if status != http.StatusOK || !bytes.Contains(raw, []byte(`"total_revoked":2`)) {
		t.Fatalf("command after the approval = HTTP %d %s", status, raw)
	}
	again, replay := revoke("identities-command", ids)
	if again != http.StatusOK || !bytes.Equal(raw, replay) {
		t.Fatalf("repeat = HTTP %d %s; want the first result", again, replay)
	}
	spent, err := h.store.GetOperationApproval(t.Context(), h.tenant, refusal.ApprovalRequest)
	if err != nil || spent.Status != store.ApprovalStatusConsumed {
		t.Fatalf("approval after the command = %+v, %v; want consumed", spent, err)
	}
}

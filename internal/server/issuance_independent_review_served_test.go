// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The applicant can review other people's requests. A handoff to the issuing
// operator must not turn that applicant into an independent signing reviewer.
func TestServedIssuanceRequestKeepsApplicantSeparateThroughSigning(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 2
	})
	review := func(subject string) string {
		return seedScopedTokenSubject(t, h.store, h.tenant, subject, string(authz.CertsIssue), string(authz.CertsRead))
	}
	applicant := seedScopedTokenSubject(t, h.store, h.tenant, "applicant@example.test", string(authz.CertsRequest), string(authz.CertsRead), string(authz.CertsIssue))
	issuer := seedScopedTokenSubject(t, h.store, h.tenant, "issuer@example.test", string(authz.IdentitiesWrite), string(authz.IdentitiesRead), string(authz.CertsRead), string(authz.CertsIssue))
	first, second := review("first@example.test"), review("second@example.test")
	request := openRequest(t, h, applicant, "separate-applicant", "gateway.example.test")
	path := "/api/v1/issuance-requests/" + request.ID
	if code, _ := secretsReqKey(t, h, http.MethodPost, path+"/approve", review("intake@example.test"), "approve-intake", nil); code != http.StatusOK {
		t.Fatalf("initial review returned %d", code)
	}
	code, body := secretsReqKey(t, h, http.MethodPost, path+"/prepare", issuer, "prepare-issued-identity", nil)
	var prepared struct {
		Request servedRequest `json:"request"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &prepared) != nil || prepared.Request.IdentityID == "" {
		t.Fatalf("prepare approved identity returned %d without a binding", code)
	}
	identityID := prepared.Request.IdentityID
	issueKey := "issuance-request-issue:" + request.ID
	issue := func() int {
		code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identityID+"/transitions", issuer, issueKey, map[string]string{"to": "issued", "reason": "fulfill approved issuance request " + request.ID})
		return code
	}
	if code = issue(); code != http.StatusForbidden {
		t.Fatalf("unreviewed signing returned %d", code)
	}
	ref := approvalForIdentityWithToken(t, h.ts, first, identityID, "issue")
	decide := func(token, key string) int {
		code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+ref.ID+"/approvals", token, key, map[string]string{"intent_digest": ref.IntentDigest})
		return code
	}
	check := func(count int, status string) {
		t.Helper()
		row, err := h.store.GetOperationApproval(t.Context(), h.tenant, ref.ID)
		if err != nil || row.Requester != "issuer@example.test" || row.RequiredApprovals != 2 || row.ApprovalCount != count || row.Status != status {
			t.Fatalf("signing request status=%s, votes=%d of %d, err=%v, want %s with %d of 2", row.Status, row.ApprovalCount, row.RequiredApprovals, err, status, count)
		}
		if n := eventCount(t, h.log, h.tenant, projections.EventApprovalDecisionRecorded); n != count {
			t.Fatalf("recorded %d decisions, want %d", n, count)
		}
	}
	check(0, store.ApprovalStatusPending)
	if code = decide(applicant, "applicant-review"); code != http.StatusForbidden {
		t.Fatalf("initial applicant's signing review returned HTTP %d, want 403", code)
	}
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+ref.ID+"/denials", applicant, "applicant-denial", map[string]string{"intent_digest": ref.IntentDigest, "reason": "review requested names"})
	if code != http.StatusForbidden || !bytes.Contains(body, []byte("original certificate applicant")) {
		t.Fatalf("applicant denial returned HTTP %d, want 403 explaining the original applicant restriction", code)
	}
	if code = decide(issuer, "issuer-review"); code != http.StatusForbidden {
		t.Fatalf("issuing operator's review returned HTTP %d, want 403", code)
	}
	check(0, store.ApprovalStatusPending)
	if code = decide(first, "independent-review-1"); code != http.StatusOK {
		t.Fatalf("first review returned %d", code)
	}
	if code, _ = approveIdentityWithToken(t, h.ts, applicant, identityID, "identity-applicant-review", ref); code != http.StatusForbidden {
		t.Fatalf("applicant's identity-specific review returned %d, want 403", code)
	}
	check(1, store.ApprovalStatusPending)
	if code = issue(); code != http.StatusForbidden {
		t.Fatalf("one independent approval allowed signing, got %d", code)
	}
	if n := eventCount(t, h.log, h.tenant, projections.EventIdentityIssued); n != 0 {
		t.Fatalf("issued before quorum: %d events", n)
	}
	if code = decide(second, "independent-review-2"); code != http.StatusOK {
		t.Fatalf("second review returned %d", code)
	}
	check(2, store.ApprovalStatusApproved)
	for range 2 {
		if code = issue(); code != http.StatusOK {
			t.Fatalf("approved signing returned %d", code)
		}
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := eventCount(t, h.log, h.tenant, projections.EventIdentityIssued); n != 1 {
		t.Fatalf("got %d issuance events, want one", n)
	}
	certs, err := h.store.ListCertificatesByIssuanceIdempotencyKey(t.Context(), h.tenant, "issue:transition:"+issueKey)
	if err != nil || len(certs) != 1 || len(certs[0].CertificateDER) == 0 {
		t.Fatalf("expected one signed certificate, got %d, err=%v", len(certs), err)
	}
}

// In the two-person way (one approval) the applicant asks and one reviewer
// approves: the reviewer's intake approval covers signing of that exact CSR,
// so the same reviewer prepares and issues without a third person.
func TestServedTwoPersonIssuanceRequestNeedsOnlyApplicantAndReviewer(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
	})
	applicant := seedScopedTokenSubject(t, h.store, h.tenant, "applicant@example.test", string(authz.CertsRequest), string(authz.CertsRead))
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer@example.test", string(authz.IdentitiesWrite), string(authz.IdentitiesRead), string(authz.CertsRead), string(authz.CertsIssue))
	request := openRequest(t, h, applicant, "two-person-applicant", "service.example.test")
	path := "/api/v1/issuance-requests/" + request.ID
	if code, _ := secretsReqKey(t, h, http.MethodPost, path+"/approve", reviewer, "approve-intake", nil); code != http.StatusOK {
		t.Fatalf("intake review returned %d", code)
	}
	code, body := secretsReqKey(t, h, http.MethodPost, path+"/prepare", reviewer, "prepare-identity", nil)
	var prepared struct {
		Request servedRequest `json:"request"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &prepared) != nil || prepared.Request.IdentityID == "" {
		t.Fatalf("prepare returned %d without a binding", code)
	}
	identityID := prepared.Request.IdentityID
	issueKey := "issuance-request-issue:" + request.ID
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identityID+"/transitions", reviewer, issueKey,
		map[string]string{"to": "issued", "reason": "fulfill approved issuance request " + request.ID})
	if code != http.StatusOK {
		t.Fatalf("signing after the intake approval returned %d: %s", code, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := eventCount(t, h.log, h.tenant, projections.EventIdentityIssued); n != 1 {
		t.Fatalf("got %d issuance events, want one", n)
	}
	if n := eventCount(t, h.log, h.tenant, projections.EventApprovalDecisionRecorded); n != 0 {
		t.Fatalf("signing recorded %d extra decisions; the intake approval should cover it", n)
	}
	certs, err := h.store.ListCertificatesByIssuanceIdempotencyKey(t.Context(), h.tenant, "issue:transition:"+issueKey)
	if err != nil || len(certs) != 1 || len(certs[0].CertificateDER) == 0 {
		t.Fatalf("expected one signed certificate, got %d, err=%v", len(certs), err)
	}
}

// The same with a requester-generated CSR: the intake approval covers signing
// only for the CSR the reviewer saw.
func TestServedTwoPersonIssuanceRequestWithCSRNeedsOnlyApplicantAndReviewer(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
	})
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "owner-author", string(authz.OwnersWrite))
	applicant := seedScopedTokenSubject(t, h.store, h.tenant, "applicant@example.test", string(authz.CertsRequest), string(authz.CertsRead))
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer@example.test", string(authz.IdentitiesWrite), string(authz.IdentitiesRead), string(authz.CertsRead), string(authz.CertsIssue))
	owner := servedCreateID(t, h, writer, "csr-owner", "/api/v1/owners", map[string]any{"kind": "user", "name": "applicant"})
	const subject = "csr.example.test"
	csr := string(subjectCSR(t, subject))
	id := servedCreateID(t, h, applicant, "csr-request", "/api/v1/issuance-requests", map[string]any{
		"subject": subject, "owner_id": owner, "csr_pem": csr, "justification": "service certificate",
	})
	path := "/api/v1/issuance-requests/" + id
	if code, raw := secretsReqKey(t, h, http.MethodPost, path+"/approve", reviewer, "approve", nil); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, raw)
	}
	code, raw := secretsReqKey(t, h, http.MethodPost, path+"/prepare", reviewer, "prepare", nil)
	var prepared struct{ Request servedRequest }
	if code != http.StatusOK || json.Unmarshal(raw, &prepared) != nil || prepared.Request.IdentityID == "" {
		t.Fatalf("prepare: %d %s", code, raw)
	}
	command := map[string]any{"to": "issued", "reason": "fulfill approved issuance request " + id, "subject_csr_pem": csr}
	code, raw = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+prepared.Request.IdentityID+"/transitions", reviewer, "issuance-request-issue:"+id, command)
	if code != http.StatusOK {
		t.Fatalf("signing the reviewed CSR after the intake approval returned %d: %s", code, raw)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := eventCount(t, h.log, h.tenant, projections.EventIdentityIssued); n != 1 {
		t.Fatalf("got %d issuance events, want one", n)
	}
}

// One person running the whole installation confirms their own request once,
// with the explicit mark: that decision stands for the signature of the same
// request while they are still the only operator. When someone else can operate
// the workspace, the signature waits for that person.
func TestServedSingleOperatorIssuanceRequestIsConfirmedOnce(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
	})
	const subject = "solo-issuer@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, subject, "*")
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, subject); err != nil {
		t.Fatal(err)
	}
	prepare := func(name, service string) (identityID, issueKey string) {
		t.Helper()
		request := openRequest(t, h, solo, name, service)
		path := "/api/v1/issuance-requests/" + request.ID
		if code, body := secretsReqKey(t, h, http.MethodPost, path+"/approve", solo, name+"-approve", map[string]any{"single_operator": true}); code != http.StatusOK {
			t.Fatalf("marked approval of the own request returned %d: %s", code, body)
		}
		code, body := secretsReqKey(t, h, http.MethodPost, path+"/prepare", solo, name+"-prepare", nil)
		var prepared struct{ Request servedRequest }
		if code != http.StatusOK || json.Unmarshal(body, &prepared) != nil || prepared.Request.IdentityID == "" {
			t.Fatalf("prepare returned %d: %s", code, body)
		}
		return prepared.Request.IdentityID, "issuance-request-issue:" + request.ID
	}
	issue := func(identityID, key string) (int, string) {
		t.Helper()
		code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identityID+"/transitions", solo, key, map[string]string{"to": "issued"})
		return code, string(body)
	}
	identityID, issueKey := prepare("solo-first", "first.solo.example.test")
	if code, body := issue(identityID, "another-issue-key"); code != http.StatusForbidden {
		t.Fatalf("signing with a key the request does not carry returned %d: %s", code, body)
	}
	if code, body := issue(identityID, issueKey); code != http.StatusOK {
		t.Fatalf("signing the confirmed request returned %d: %s", code, body)
	}
	if n := eventCount(t, h.log, h.tenant, projections.EventApprovalDecisionRecorded); n != 0 {
		t.Fatalf("the signature recorded %d more decisions, want the one marked confirmation to cover it", n)
	}

	identityID, issueKey = prepare("solo-second", "second.solo.example.test")
	if code, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/second-operator", solo, "add-second",
		map[string]any{"display_name": "second", "email": "second@solo.example.test", "roles": []string{"operator"}, "source": "manual"}); code != http.StatusOK {
		t.Fatalf("add a second operator: %d %s", code, body)
	}
	if code, body := issue(identityID, issueKey); code != http.StatusForbidden || !strings.Contains(body, "identity_approval_required") {
		t.Fatalf("signing after a second operator joined returned %d: %s; want that person's approval", code, body)
	}
}

// The intake approval never covers a signing the applicant starts for an
// identity that no approved request names, nor one with more than one
// required approval; TestServedIssuanceRequestKeepsApplicantSeparateThroughSigning
// keeps the two-approver case.

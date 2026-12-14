// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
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

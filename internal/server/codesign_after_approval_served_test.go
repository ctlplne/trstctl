// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// The only operator of an installation signs without a second person: they ask, confirm
// their own request with the explicit mark, and the same command signs.
func TestServedCodeSigningSingleOperatorSignsWithoutASecondPerson(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	const subject = "solo-release@example.test"
	solo := seedScopedTokenSubject(t, f.h.store, f.h.tenant, subject, "*")
	if _, err := f.h.srv.orch.SetSingleOperator(t.Context(), f.h.tenant, true, subject); err != nil {
		t.Fatal(err)
	}
	sign := func() (int, []byte) {
		return doBearer(t, f.h.ts, http.MethodPost, "/api/v1/code-signing/sign", solo, "solo-release-1", f.body)
	}
	if status, out := sign(); status != http.StatusForbidden {
		t.Fatalf("the first call: HTTP %d %s; want to wait for an approval", status, out)
	}
	pending, err := f.h.store.ListOperationApprovals(t.Context(), f.h.tenant, store.ApprovalStatusPending, 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending approvals = %d, %v", len(pending), err)
	}
	if status, out := doBearer(t, f.h.ts, http.MethodPost, "/api/v1/approval-requests/"+pending[0].ID+"/approvals", solo, "solo-confirm",
		map[string]any{"intent_digest": pending[0].IntentDigest, "single_operator": true}); status != http.StatusOK {
		t.Fatalf("the operator's own confirmation: HTTP %d %s", status, out)
	}
	if status, out := sign(); status != http.StatusOK {
		t.Fatalf("the command after the confirmation: HTTP %d %s", status, out)
	}
}

// A certificate that was revoked after the signing was approved stops the approved signing,
// when the command is asked again and when the worker signs.
func TestServedCodeSigningCertificateRevokedAfterApprovalRefusesTheApprovedSigning(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	if status, out := f.sign(t); status != http.StatusForbidden {
		t.Fatalf("unapproved sign: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	ctx := context.Background()
	info, err := certinfo.Inspect(f.leaf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.store.UpsertCertificate(ctx, store.Certificate{TenantID: f.h.tenant, Subject: info.Subject,
		Fingerprint: info.SHA256Fingerprint, CertificateDER: f.leaf, Source: "import"}); err != nil {
		t.Fatal(err)
	}
	if err := f.h.srv.codeSign.refuseUnusableKey(ctx, f.h.tenant, "release-key"); err != nil {
		t.Fatalf("a key with a good certificate refused: %v", err)
	}
	if err := f.h.store.WithTenant(ctx, f.h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE certificates SET status = 'revoked', revocation_reason = 'keyCompromise', revoked_at = now()
			WHERE tenant_id = $1 AND fingerprint = $2`, f.h.tenant, info.SHA256Fingerprint)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var refusal *api.CodeSigningRefusal
	if err := f.h.srv.codeSign.refuseUnusableKey(ctx, f.h.tenant, "release-key"); !asCodeSigningRefusal(err, &refusal) || refusal.Code != api.CodeSigningCertificateRevoked {
		t.Fatalf("the worker's check after the revocation = %v; want %s", err, api.CodeSigningCertificateRevoked)
	}
	status, out := f.sign(t)
	var answer map[string]any
	if json.Unmarshal(out, &answer) != nil || status != http.StatusConflict || answer["code"] != api.CodeSigningCertificateRevoked {
		t.Fatalf("the approved signing after the revocation: HTTP %d %s; want 409 %s", status, out, api.CodeSigningCertificateRevoked)
	}
}

func asCodeSigningRefusal(err error, target **api.CodeSigningRefusal) bool {
	refusal, ok := err.(*api.CodeSigningRefusal)
	if ok {
		*target = refusal
	}
	return ok
}

// The list of signatures says which digest each one covers.
func TestServedCodeSigningListShowsTheSignedDigest(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	if status, out := f.sign(t); status != http.StatusForbidden {
		t.Fatalf("unapproved sign: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	if status, out := f.sign(t); status != http.StatusOK {
		t.Fatalf("sign after approval: HTTP %d %s", status, out)
	}
	want := fmt.Sprintf("%x", crypto.SHA256Sum([]byte("release")))
	reader := seedScopedTokenSubject(t, f.h.store, f.h.tenant, "reader@example.test", "*")
	deadline := time.Now().Add(20 * time.Second)
	for {
		status, out := doBearer(t, f.h.ts, http.MethodGet, "/api/v1/code-signing/identities", reader, "", nil)
		var list api.CodeSigningIdentityList
		if status == http.StatusOK && json.Unmarshal(out, &list) == nil && len(list.Items) == 1 && list.Items[0].Status == "completed" {
			if list.Items[0].Digest != want {
				t.Fatalf("listed digest = %q, want %q (%s)", list.Items[0].Digest, want, out)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no completed signature in the list: HTTP %d %s", status, out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type codeSigningApprovalFixture struct {
	h                *servedHarness
	signer, approver string
	body             map[string]any
	leaf             []byte
}

// newCodeSigningApprovalFixture serves code signing with dual control and the
// default policy, so the whole journey runs as it does with two-person control on.
func newCodeSigningApprovalFixture(t *testing.T, options ...func(*Deps)) codeSigningApprovalFixture {
	t.Helper()
	signingKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signingKey.Destroy)
	ca := newP9CA(t)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "release signer", RequestedEKUs: []string{"codeSigning"}}, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := [][]byte{ca.issue(t, csr, "codeSigning"), ca.rootDER}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnablePolicyGate = true
		d.RequireApproval, d.RequiredApprovals = true, 1
		// The served binary stages a sealed command under the deployment's
		// receipt key. The harness installs it the same way, so a projector
		// built without it fails here as it does there.
		d.LicensedProjectionOptions = append(d.LicensedProjectionOptions,
			projections.WithProtectedStagedDigest(protectedStageDigestFromKey(d.KEK)))
		d.CodeSigning = CodeSigningConfig{
			Keys:            codeSigningKeyMap{keys: map[string]crypto.DigestSigner{"release-key": testOperationDigestSigner{DigestSigner: signingKey}}},
			KeyCertificates: map[string][][]byte{codeSigningKeyIdentity(servedTestTenant, "release-key"): chain},
		}
		for _, option := range options {
			option(d)
		}
	})
	startServedExternalCADispatcher(t, h)
	ctx := context.Background()
	return codeSigningApprovalFixture{
		h:        h,
		signer:   seedServedAPIToken(t, ctx, h.store, h.tenant, "release-bot", []string{string(authz.KeysRead), string(authz.KeysWrite)}),
		approver: seedServedAPIToken(t, ctx, h.store, h.tenant, "security-approver", []string{string(authz.CertsIssue), string(authz.KeysApprove)}),
		body:     map[string]any{"key_id": "release-key", "artifact_type": "file", "digest": crypto.SHA256Sum([]byte("release"))},
		leaf:     chain[0],
	}
}

// sign sends the one signing command, always under the same Idempotency-Key.
func (f codeSigningApprovalFixture) sign(t *testing.T) (int, []byte) {
	t.Helper()
	return doBearer(t, f.h.ts, http.MethodPost, "/api/v1/code-signing/sign", f.signer, "first-call-after-approval", f.body)
}

// decide answers the one pending approval request and returns it.
func (f codeSigningApprovalFixture) decide(t *testing.T, decision string, body map[string]string) store.OperationApprovalRequest {
	t.Helper()
	rows, err := f.h.store.ListOperationApprovals(context.Background(), f.h.tenant, "pending", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("pending approvals = %d, %v", len(rows), err)
	}
	body["intent_digest"] = rows[0].IntentDigest
	if status, out := doBearer(t, f.h.ts, http.MethodPost, "/api/v1/approval-requests/"+rows[0].ID+"/"+decision, f.approver, "decide-"+decision+"-"+rows[0].ID, body); status != http.StatusOK {
		t.Fatalf("%s: HTTP %d %s", decision, status, out)
	}
	return rows[0]
}

// The first signing call after an approval signs: the projector that records
// the approved command must carry the same protected receipt key that the
// event ingress used to stage it.
func TestServedCodeSigningFirstCallAfterApprovalSigns(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	if status, out := f.sign(t); status != http.StatusForbidden {
		t.Fatalf("unapproved sign: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	if status, out := f.sign(t); status != http.StatusOK {
		t.Fatalf("first call after approval: HTTP %d %s", status, out)
	}
}

// A denied request answers with a code of its own, the request, who denied it
// and why, so a pipeline stops instead of waiting for a decision.
func TestServedCodeSigningDeniedRequestAnswersApprovalDenied(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	if status, out := f.sign(t); status != http.StatusForbidden || bytes.Contains(out, []byte(api.ApprovalDeniedCode)) {
		t.Fatalf("waiting request: HTTP %d %s", status, out)
	}
	request := f.decide(t, "denials", map[string]string{"reason": "not this build"})
	status, out := f.sign(t)
	var raw map[string]any
	if err := json.Unmarshal(out, &raw); err != nil {
		t.Fatal(err)
	}
	if status != http.StatusForbidden || raw["code"] != api.ApprovalDeniedCode || raw["approval_request_id"] != request.ID ||
		raw["denied_by"] != "security-approver" || raw["denial_reason"] != "not this build" {
		t.Fatalf("denied request: HTTP %d %s", status, out)
	}
}

// Every projector of a code-signing event comes from the service's projector
// method, which carries the receipt key. A second place that builds one would
// fail the first call after an approval again, so this lists the places.
func TestCodeSigningProjectorsComeFromOneMethod(t *testing.T) {
	files, err := filepath.Glob("codesign*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("code-signing sources: %v %v", files, err)
	}
	var sites []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file) // #nosec G304 -- a source file of this package (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(source), "\n") {
			if strings.Contains(line, "projections.New(") {
				sites = append(sites, fmt.Sprintf("%s:%d", file, i+1))
			}
		}
	}
	if len(sites) != 1 || !strings.HasPrefix(sites[0], "codesign.go:") {
		t.Fatalf("projections.New is called at %v; build code-signing projectors with servedCodeSigningService.projector", sites)
	}
}

// A request that cannot succeed is refused before anybody is asked to approve
// it, with a code of its own for each reason.
func TestServedCodeSigningRefusesBeforeAnyApproval(t *testing.T) {
	denyAll := func(d *Deps) { d.PolicyModule = "package trstctl.policy\n\ndefault allow := false\n" }
	for _, c := range []struct {
		name    string
		options []func(*Deps)
		prepare func(*testing.T, codeSigningApprovalFixture)
		status  int
		code    string
	}{
		{"the policy denies it", []func(*Deps){denyAll}, nil, http.StatusForbidden, api.CodeSigningPolicyDenied},
		{"the certificate has ended", nil, func(t *testing.T, f codeSigningApprovalFixture) {
			f.h.srv.codeSign.now = func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }
		}, http.StatusConflict, api.CodeSigningCertificateExpired},
		{"the certificate is not valid yet", nil, func(t *testing.T, f codeSigningApprovalFixture) {
			f.h.srv.codeSign.now = func() time.Time { return time.Now().Add(-30 * 24 * time.Hour) }
		}, http.StatusConflict, api.CodeSigningCertificateNotYetValid},
		{"the certificate is revoked", nil, func(t *testing.T, f codeSigningApprovalFixture) {
			ctx := context.Background()
			info, err := certinfo.Inspect(f.leaf)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.h.store.UpsertCertificate(ctx, store.Certificate{TenantID: f.h.tenant, Subject: info.Subject,
				Fingerprint: info.SHA256Fingerprint, CertificateDER: f.leaf, Source: "import"}); err != nil {
				t.Fatal(err)
			}
			if err := f.h.store.WithTenant(ctx, f.h.tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE certificates SET status = 'revoked', revocation_reason = 'keyCompromise', revoked_at = now()
					WHERE tenant_id = $1 AND fingerprint = $2`, f.h.tenant, info.SHA256Fingerprint)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}, http.StatusConflict, api.CodeSigningCertificateRevoked},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newCodeSigningApprovalFixture(t, c.options...)
			if c.prepare != nil {
				c.prepare(t, f)
			}
			status, out := f.sign(t)
			var answer map[string]any
			if err := json.Unmarshal(out, &answer); err != nil || status != c.status || answer["code"] != c.code {
				t.Fatalf("sign = HTTP %d %s; want %d with code %s", status, out, c.status, c.code)
			}
			if pending, err := f.h.store.ListOperationApprovals(context.Background(), f.h.tenant, "pending", 10); err != nil || len(pending) != 0 {
				t.Fatalf("a refused request asked for %d approvals (%v)", len(pending), err)
			}
		})
	}
}

// The approval review shows the artifact name and the reason the caller gave,
// and a name with a control character is refused.
func TestServedCodeSigningApprovalShowsArtifactNameAndReason(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	f.body["artifact_name"], f.body["reason"] = "acme-agent-1.0.0.bin", "release 1.0.0"
	if status, out := f.sign(t); status != http.StatusForbidden {
		t.Fatalf("sign = HTTP %d %s", status, out)
	}
	pending, err := f.h.store.ListOperationApprovals(context.Background(), f.h.tenant, "pending", 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending approvals = %d, %v", len(pending), err)
	}
	if !strings.Contains(pending[0].Reason, "release 1.0.0") || !slices.Contains(pending[0].EvidenceRefs, "artifact-name:acme-agent-1.0.0.bin") {
		t.Fatalf("the approval shows reason %q and evidence %v; want the caller's name and reason", pending[0].Reason, pending[0].EvidenceRefs)
	}
	f.body["artifact_name"] = "bad\nname"
	if status, out := doBearer(t, f.h.ts, http.MethodPost, "/api/v1/code-signing/sign", f.signer, "bad-name", f.body); status != http.StatusBadRequest {
		t.Fatalf("a name with a control character = HTTP %d %s; want 400", status, out)
	}
}

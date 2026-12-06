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

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// C0374: under dual control a code-signing key's certificate request, chain
// attach and chain removal each consume one approval from a second member,
// bound to the key, the action and what it acts on. The requester cannot
// approve their own command, an approval for one leaf does not cover another,
// a used approval does not cover a second command, and a key with an issuer
// allow-list accepts only a chain from a pinned CA.
func TestC0374ServedKeyAdminNeedsSingleUseApproval(t *testing.T) {
	signingKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signingKey.Destroy)
	pinned, stranger := newP9CA(t), newP9CA(t)
	const keyID = "release-key-c0374"
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval, d.RequiredApprovals = true, 1
		d.CodeSigning = CodeSigningConfig{
			Keys:          codeSigningKeyMap{keys: map[string]crypto.DigestSigner{keyID: testOperationDigestSigner{DigestSigner: signingKey}}},
			KeyIssuerPins: map[string][]string{codeSigningKeyIdentity(servedTestTenant, keyID): {crypto.SHA256Hex(pinned.rootDER)}},
		}
	})
	ctx := context.Background()
	admin := seedServedAPIToken(t, ctx, h.store, h.tenant, "release-admin", []string{string(authz.KeysRead), string(authz.KeysWrite), string(authz.KeysApprove)})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "key-approver", []string{string(authz.KeysApprove)})
	issuer := seedServedAPIToken(t, ctx, h.store, h.tenant, "cert-issuer", []string{string(authz.CertsIssue)})
	const certRoute = "/api/v1/code-signing/keys/" + keyID + "/certificate"
	const csrRoute = "/api/v1/code-signing/keys/" + keyID + "/csr"

	chainFrom := func(ca p9CA) (string, string) {
		t.Helper()
		csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "release signer", RequestedEKUs: []string{"codeSigning"}}, signingKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf := ca.issue(t, csr, "codeSigning")
		info, err := certinfo.Inspect(leaf)
		if err != nil {
			t.Fatal(err)
		}
		return string(append(crypto.EncodeCertificatePEM(leaf), crypto.EncodeCertificatePEM(ca.rootDER)...)), strings.ToLower(info.SHA256Fingerprint)
	}
	pending := func(action, evidence string) store.OperationApprovalRequest {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			rows, err := h.store.ListOperationApprovals(ctx, h.tenant, store.ApprovalStatusPending, 50)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.ResourceKind == "code_signing" && row.Action == action && slices.Contains(row.EvidenceRefs, evidence) {
					return row
				}
			}
		}
		t.Fatalf("no pending %s approval carrying %s", action, evidence)
		return store.OperationApprovalRequest{}
	}
	approve := func(token string, request store.OperationApprovalRequest) (int, []byte) {
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+request.ID+"/approvals", token,
			"c0374-approve-"+request.ID+"-"+token[len(token)-6:], map[string]string{"intent_digest": request.IntentDigest})
	}

	// A chain from a CA the key does not pin is refused before any approval.
	strangerChain, _ := chainFrom(stranger)
	if status, body := secretsReqKey(t, h, http.MethodPut, certRoute, admin, "c0374-stranger", map[string]any{"chain_pem": strangerChain}); status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "allowed_issuer_sha256") {
		t.Fatalf("a chain from an unpinned CA = %d %s; want 422", status, body)
	}

	// Attach: the first call opens the approval and attaches nothing.
	chain, leaf := chainFrom(pinned)
	if status, body := secretsReqKey(t, h, http.MethodPut, certRoute, admin, "c0374-attach", map[string]any{"chain_pem": chain}); status != http.StatusForbidden || !strings.Contains(string(body), "approval_required:codesign:") {
		t.Fatalf("an unapproved attach = %d %s; want 403 naming the approval", status, body)
	}
	if status, _ := secretsReq(t, h, http.MethodGet, certRoute, admin, nil); status != http.StatusNotFound {
		t.Fatalf("an unapproved attach is served: %d", status)
	}
	request := pending("attach_certificate", "leaf-sha256:"+leaf)
	if request.Requester != "release-admin" || !slices.Contains(request.EvidenceRefs, "key:"+keyID) {
		t.Fatalf("the approval does not bind requester and key: %+v", request)
	}
	// The requester holds keys:approve and still cannot approve their own
	// command; a member who may only issue certificates cannot review it.
	if status, body := approve(admin, request); status == http.StatusOK {
		t.Fatalf("the requester approved their own attach: %s", body)
	}
	if status, body := approve(issuer, request); status == http.StatusOK {
		t.Fatalf("a member without keys:approve approved the attach: %s", body)
	}
	if status, body := approve(approver, request); status != http.StatusOK {
		t.Fatalf("approve attach: %d %s", status, body)
	}
	// The approval is for this leaf: another chain under the same idempotency
	// key is a different command and stays unapproved.
	otherChain, _ := chainFrom(pinned)
	if status, body := secretsReqKey(t, h, http.MethodPut, certRoute, admin, "c0374-attach-other", map[string]any{"chain_pem": otherChain}); status != http.StatusForbidden {
		t.Fatalf("an approval for one leaf attached another: %d %s", status, body)
	}
	var attached api.CodeSigningKeyCertificate
	status, body := secretsReqKey(t, h, http.MethodPut, certRoute, admin, "c0374-attach", map[string]any{"chain_pem": chain})
	if status != http.StatusOK || json.Unmarshal(body, &attached) != nil || strings.ToLower(attached.LeafFingerprint) != leaf || attached.Source != "attached" {
		t.Fatalf("the approved attach = %d %s", status, body)
	}
	consumed, err := h.store.GetOperationApproval(ctx, h.tenant, request.ID)
	if err != nil || consumed.Status != store.ApprovalStatusConsumed {
		t.Fatalf("the attach approval after use: %+v %v", consumed, err)
	}

	// Certificate request: one approval, one request, bound to the subject.
	csrBody := map[string]any{"common_name": "release signer"}
	if status, body := secretsReqKey(t, h, http.MethodPost, csrRoute, admin, "c0374-csr", csrBody); status != http.StatusForbidden {
		t.Fatalf("an unapproved certificate request = %d %s; want 403", status, body)
	}
	csrRequest := pending("csr", "common-name-sha256:"+crypto.SHA256Hex([]byte("release signer")))
	if status, body := approve(approver, csrRequest); status != http.StatusOK {
		t.Fatalf("approve csr: %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, csrRoute, admin, "c0374-csr", csrBody); status != http.StatusOK || !strings.Contains(string(body), "CERTIFICATE REQUEST") {
		t.Fatalf("the approved certificate request = %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, csrRoute, admin, "c0374-csr-again", csrBody); status != http.StatusForbidden {
		t.Fatalf("a second certificate request rode the used approval: %d %s", status, body)
	}

	// Removal: governed the same way; afterwards the key has no chain.
	if status, body := secretsReqKey(t, h, http.MethodDelete, certRoute, admin, "c0374-detach", nil); status != http.StatusForbidden {
		t.Fatalf("an unapproved removal = %d %s; want 403", status, body)
	}
	if status, _ := secretsReq(t, h, http.MethodGet, certRoute, admin, nil); status != http.StatusOK {
		t.Fatalf("an unapproved removal took the chain away: %d", status)
	}
	if status, body := approve(approver, pending("detach_certificate", "leaf-sha256:"+leaf)); status != http.StatusOK {
		t.Fatalf("approve removal: %d %s", status, body)
	}
	var detached api.CodeSigningKeyCertificateDetached
	status, body = secretsReqKey(t, h, http.MethodDelete, certRoute, admin, "c0374-detach", nil)
	if status != http.StatusOK || json.Unmarshal(body, &detached) != nil || detached.LeafFingerprint != leaf || detached.ConfiguredChainServed {
		t.Fatalf("the approved removal = %d %s", status, body)
	}
	if status, _ := secretsReq(t, h, http.MethodGet, certRoute, admin, nil); status != http.StatusNotFound {
		t.Fatalf("the removed chain is still served: %d", status)
	}
	if replay, replayBody := secretsReqKey(t, h, http.MethodDelete, certRoute, admin, "c0374-detach", nil); replay != http.StatusOK || string(replayBody) != string(body) {
		t.Fatalf("an exact retry of the removal = %d %s", replay, replayBody)
	}
}

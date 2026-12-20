// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func issueRequesterLeaf(t *testing.T, h *servedHarness, token, owner, name, key string) (string, store.Certificate) {
	t.Helper()
	id := servedCreateID(t, h, token, key+"-identity", "/api/v1/identities", map[string]string{"kind": "x509_certificate", "name": name, "owner_id": owner})
	path := "/api/v1/identities/" + id + "/transitions"
	code, _ := secretsReqKey(t, h, http.MethodPost, path, token, key+"-issue", map[string]string{"to": "issued", "subject_csr_pem": string(subjectCSR(t, name))})
	if code != http.StatusOK {
		t.Fatalf("requester issue HTTP %d", code)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, ok, err := h.store.LatestActiveIdentityCertificate(t.Context(), h.tenant, id)
	if err != nil || !ok || c.KeyOrigin != "requester" || c.OwnerID == nil || *c.OwnerID != owner {
		t.Fatalf("missing requester leaf or wrong original owner, found=%t origin=%q err=%v", ok, c.KeyOrigin, err)
	}
	return id, c
}

func TestServedRequesterDeployRefusesBeforeRecordingDelivery(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "requester-operator", "*")
	owner := servedCreateID(t, h, tok, "app-owner", "/api/v1/owners", map[string]string{"kind": "workload", "name": "app"})
	id, _ := issueRequesterLeaf(t, h, tok, owner, "first.example.test", "first")
	path := "/api/v1/identities/" + id + "/transitions"
	state := func() (uint64, int, uint64) {
		t.Helper()
		seq, err := h.log.LastSequence(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var jobs int
		if err := h.store.SystemPool().QueryRow(ctx, "SELECT count(*) FROM outbox WHERE tenant_id=$1", h.tenant).Scan(&jobs); err != nil {
			t.Fatal(err)
		}
		_, version, err := h.store.IdentityApprovalTarget(ctx, h.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return seq, jobs, version
	}
	seq, jobs, v := state()
	body := map[string]string{"to": "deployed"}
	code, raw := secretsReq(t, h, http.MethodPost, path+"/preview", tok, body)
	var plan struct {
		Ready    *bool
		Warnings []string
	}
	if code != http.StatusOK || json.Unmarshal(raw, &plan) != nil || plan.Ready == nil || *plan.Ready || !strings.Contains(strings.Join(plan.Warnings, " "), "private key") {
		t.Errorf("requester preview HTTP %d, want blocked with custody guidance", code)
	}
	if code, raw = secretsReqKey(t, h, http.MethodPost, path, tok, "requester-deploy", body); code != http.StatusConflict || !strings.Contains(string(raw), "private key") {
		t.Errorf("deploy HTTP %d, want 409 explaining who holds the key", code)
	}
	if after, queued, version := state(); after != seq || queued != jobs || version != v {
		t.Errorf("refusal changed events %d→%d, outbox %d→%d, version %d→%d", seq, after, jobs, queued, v, version)
	}
	if identity, err := h.store.GetIdentity(ctx, h.tenant, id); err != nil || identity.Status != "issued" {
		t.Fatalf("identity after refusal = %q, err=%v", identity.Status, err)
	}
}

func TestServedSelectedRenewalAfterCertificateReassignment(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "renew-operator", "*")
	app := servedCreateID(t, h, tok, "app-owner", "/api/v1/owners", map[string]string{"kind": "workload", "name": "orders"})
	operator := servedCreateID(t, h, tok, "responder", "/api/v1/owners", map[string]string{"kind": "user", "name": "Orders on call"})
	const name = "orders.example.test"
	id, original := issueRequesterLeaf(t, h, tok, app, name, "orders")
	otherID, other := issueRequesterLeaf(t, h, tok, app, name, "another-listener")
	// Reproduce the previous release's accepted transition without claiming
	// that an external deployment actually succeeded.
	if err := h.srv.orch.Transition(ctx, h.tenant, id, orchestrator.StateDeployed, "legacy transition without a successful connector receipt"); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/identities/" + id + "/transitions"
	preview := func() map[string]any {
		t.Helper()
		body := map[string]any{"to": "renewing", "reason": "renew the reviewed leaf", "selected_certificate_id": original.ID}
		code, raw := secretsReq(t, h, http.MethodPost, path+"/preview", tok, body)
		var plan map[string]any
		if code != http.StatusOK || json.Unmarshal(raw, &plan) != nil || plan["ready"] != true || plan["request_fingerprint"] == nil || plan["expected_version"] == nil {
			t.Fatalf("renewal review HTTP %d, expected a ready plan", code)
		}
		body["expected_version"] = plan["expected_version"]
		body["preview_fingerprint"] = plan["request_fingerprint"]
		return body
	}
	prior := preview()
	assignment := map[string]any{"owner_id": operator, "reason": "Responder handles certificate expiration.", "inventory_ids": []string{"certificate/" + original.ID}}
	if code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", tok, "assign", assignment); code != http.StatusOK {
		t.Fatalf("assign HTTP %d", code)
	}
	reviewed := preview()
	if prior["preview_fingerprint"] == reviewed["preview_fingerprint"] {
		t.Error("certificate reassignment did not invalidate the earlier review")
	} else if code, _ := secretsReqKey(t, h, http.MethodPost, path, tok, "stale", prior); code != http.StatusConflict {
		t.Fatalf("stale review HTTP %d, want 409", code)
	}
	var successorID string
	for i := 0; i < 2; i++ {
		if code, _ := secretsReqKey(t, h, http.MethodPost, path, tok, "renew-orders", reviewed); code != http.StatusOK {
			t.Fatalf("renew HTTP %d", code)
		}
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		successor, ok, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, id)
		if err != nil || !ok || successor.Fingerprint == original.Fingerprint || successor.ReplacesID == nil || *successor.ReplacesID != original.ID {
			t.Fatalf("attempt %d did not replace the selected predecessor, found=%t err=%v", i+1, ok, err)
		}
		if successor.OwnerID == nil || *successor.OwnerID != operator || successor.KeyOrigin != "requester" {
			t.Fatal("renewal lost the responder or the requester key origin")
		}
		if i == 1 && successor.ID != successorID {
			t.Fatal("replay minted another successor")
		}
		successorID = successor.ID
		before, err := certinfo.Inspect(original.CertificateDER)
		if err != nil {
			t.Fatal(err)
		}
		after, err := certinfo.Inspect(successor.CertificateDER)
		if err != nil || before.SPKISHA256 != after.SPKISHA256 {
			t.Fatalf("requester public key changed: %v", err)
		}
		if got, ok, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, otherID); err != nil || !ok || got.ID != other.ID {
			t.Fatalf("unrelated listener changed: %v", err)
		}
		if identity, err := h.store.GetIdentity(ctx, h.tenant, id); err != nil || identity.OwnerID != app {
			t.Fatalf("managing identity owner changed: %v", err)
		}
	}
}

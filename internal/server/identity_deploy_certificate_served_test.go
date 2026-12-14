// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedDeployWaitsForBoundPublicCertificate(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "deploy-operator", "*")
	owner := servedCreateID(t, h, tok, "deploy-owner", "/api/v1/owners", map[string]string{"kind": "workload", "name": "deploy-owner"})
	id := servedCreateID(t, h, tok, "deploy-id", "/api/v1/identities", map[string]string{
		"kind": "x509_certificate", "name": "deploy.example.test", "owner_id": owner,
	})
	path := "/api/v1/identities/" + id + "/transitions"
	if code, _ := secretsReqKey(t, h, http.MethodPost, path, tok, "queued-issue", map[string]string{"to": "issued"}); code != http.StatusOK {
		t.Fatalf("issuance returned %d", code)
	}
	if _, found, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, id); err != nil || found {
		t.Fatalf("before the worker ran, certificate found=%t err=%v", found, err)
	}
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
	deploy := map[string]string{"to": "deployed"}
	preview := func() (bool, string) {
		t.Helper()
		code, raw := secretsReq(t, h, http.MethodPost, path+"/preview", tok, deploy)
		var plan struct {
			Ready    *bool
			Warnings []string
		}
		if code != http.StatusOK || json.Unmarshal(raw, &plan) != nil || plan.Ready == nil {
			t.Fatalf("deploy preview status=%d, expected a readiness decision", code)
		}
		return *plan.Ready, strings.Join(plan.Warnings, " ")
	}
	seq, jobs, version := state()
	if ready, why := preview(); ready || !strings.Contains(why, "certificate") {
		t.Errorf("pending issuance preview ready=%t warnings=%q", ready, why)
	}
	if code, raw := secretsReqKey(t, h, http.MethodPost, path, tok, "early-deploy", deploy); code != http.StatusConflict || !strings.Contains(string(raw), "certificate") {
		t.Errorf("early deployment returned %d, want 409 explaining the missing certificate", code)
	}
	if s, j, v := state(); s != seq || j != jobs || v != version {
		t.Fatalf("premature deployment changed event sequence %d→%d, outbox %d→%d, version %d→%d", seq, s, jobs, j, version, v)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if cert, ok, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, id); err != nil || !ok || len(cert.CertificatePEM) == 0 {
		t.Fatalf("missing issued certificate: found=%t err=%v", ok, err)
	}
	if ready, why := preview(); !ready {
		t.Fatalf("deploy still blocked after signing: %q", why)
	}
	if code, _ := secretsReqKey(t, h, http.MethodPost, path, tok, "after-issue-deploy", deploy); code != http.StatusOK {
		t.Fatalf("deployment after signing returned %d", code)
	}
}

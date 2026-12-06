// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/breakglass"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

// TestServedSingleOperatorBreakglassIssuesAlone: with breakglass.single_operator
// (threshold 1, a one-entry roster) the tenant's lone operator opens and approves
// an online break-glass ceremony and the emergency certificate is issued. The
// self-approval is refused without the explicit mark and while the tenant's
// single-operator mode is off; with both it is recorded as sole_operator and
// stands for the threshold, including at execution after a second operator joins.
// Another subject cannot use the mark, and once a second operator exists the
// standing is gone for the next ceremony.
func TestServedSingleOperatorBreakglassIssuesAlone(t *testing.T) {
	const soloSubject = "solo-bg@example.test"
	var caDER, pubDER []byte
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		const handle = "breakglass-single-operator"
		signer, err := d.Signer.Client().GenerateDualControlKeyHandle(context.Background(), crypto.ECDSAP256, handle,
			[]signing.KeyPurpose{signing.PurposeCASign}, signing.PurposeCASign, d.SignAuthorizer)
		if err != nil {
			t.Fatalf("create persisted break-glass signer: %v", err)
		}
		issued, err := crypto.SelfSignedHierarchyCA(signer, crypto.HierarchyCAProfile{
			CommonName: "Single Operator Breakglass CA", MaxPathLen: 1, TTL: 24 * time.Hour,
		})
		if err != nil {
			t.Fatalf("create signer-backed break-glass CA: %v", err)
		}
		caDER = issued.CertificateDER
		pubDER = append([]byte(nil), signer.Public().DER...)
		cfg := config.Breakglass{
			Enabled: true, OnlineEnabled: true, CACertFile: "configured", PublicKeyFile: "configured",
			TenantID: servedTestTenant, SignerHandle: handle, Operators: []string{soloSubject}, Threshold: 1, SingleOperator: true,
		}
		if err := cfg.ValidateEnabled(); err != nil {
			t.Fatalf("single-operator break-glass config refused: %v", err)
		}
		runtime, err := breakglassRotationFromConfig(context.Background(), cfg, d.Store, d.Log, d.Signer, d.SignAuthorizer, caDER, pubDER)
		if err != nil {
			t.Fatalf("assemble online break-glass runtime: %v", err)
		}
		d.BreakglassCACertDER = caDER
		d.BreakglassPublicKeyDER = pubDER
		d.BreakglassIssuer = runtime
		d.BreakglassCeremonies = runtime
		d.BreakglassRotation = runtime
		d.BreakglassReconciler = runtime
	})
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")
	outsider := seedScopedTokenSubject(t, h.store, h.tenant, "outsider-bg@example.test", "issuers:write", "issuers:read")

	workload, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(workload.Destroy)
	csrFor := func(subject string) []byte {
		t.Helper()
		der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: subject, DNSNames: []string{subject}}, workload)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	intent := func(id, subject string) map[string]any {
		return map[string]any{
			"request_id": id, "subject": subject, "csr_der": csrFor(subject),
			"reason": "single operator recovery while the primary issuer is down", "ttl_seconds": 600,
		}
	}
	approve := func(token, idem, ceremonyID string, single bool) (int, string) {
		t.Helper()
		var body any
		if single {
			body = map[string]any{"single_operator": true}
		}
		code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+ceremonyID+"/approvals", token, idem, body)
		return code, string(raw)
	}
	start := func(idem string, req map[string]any) string {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/breakglass/issue-ceremonies", solo, idem, req)
		var c api.BreakglassCeremony
		if code != http.StatusCreated || json.Unmarshal(raw, &c) != nil || c.ID == "" || c.Threshold != 1 {
			t.Fatalf("start break-glass ceremony: %d %s; want a threshold-1 ceremony", code, raw)
		}
		return c.ID
	}

	first := intent("single-op-breakglass-1", "solo-one.svc.example.test")
	id := start("sobg-start-1", first)
	first["ceremony_id"] = id

	if code, body := approve(solo, "sobg-plain", id, false); code != http.StatusConflict {
		t.Fatalf("own approval without the mark: %d %s; want today's 409 refusal", code, body)
	}
	if code, body := approve(solo, "sobg-mode-off", id, true); code != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval while the mode is off: %d %s", code, body)
	}
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, soloSubject); err != nil {
		t.Fatalf("set single-operator mode: %v", err)
	}
	if code, body := approve(outsider, "sobg-outsider", id, true); code != http.StatusForbidden || !strings.Contains(body, "single_operator is for the ceremony opener") {
		t.Fatalf("another subject using the mark: %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/breakglass/issue", solo, "sobg-early", first); code != http.StatusUnprocessableEntity {
		t.Fatalf("issue before any approval: %d %s; want 422", code, body)
	}
	if code, body := approve(solo, "sobg-approve", id, true); code != http.StatusOK {
		t.Fatalf("single-operator break-glass approval: %d %s", code, body)
	}
	var sole bool
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT sole_operator FROM ca_ceremony_approvals WHERE tenant_id = $1 AND ceremony_id = $2 AND custodian = $3`,
		h.tenant, id, soloSubject).Scan(&sole); err != nil || !sole {
		t.Fatalf("recorded approval: sole_operator=%v err=%v", sole, err)
	}

	// A second operator joins before execution: the recorded approval stands.
	if st, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/second-op-bg", solo, "sobg-second",
		map[string]any{"display_name": "second", "email": "second-bg@solo.example.test", "roles": []string{"operator"}, "source": "manual"}); st != http.StatusOK {
		t.Fatalf("add second operator: %d %s", st, body)
	}
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/breakglass/issue", solo, "sobg-issue", first)
	var issued struct {
		Bundle breakglass.Bundle `json:"bundle"`
	}
	if code != http.StatusCreated || json.Unmarshal(raw, &issued) != nil || len(issued.Bundle.Approvals) != 1 || issued.Bundle.Approvals[0] != soloSubject {
		t.Fatalf("single-operator break-glass issue: %d %s", code, raw)
	}
	if err := breakglass.Verify(issued.Bundle, caDER, pubDER); err != nil {
		t.Fatalf("issued bundle does not verify: %v", err)
	}

	// With a second operator present the standing is gone for a new ceremony.
	next := start("sobg-start-2", intent("single-op-breakglass-2", "solo-two.svc.example.test"))
	if code, body := approve(solo, "sobg-approve-2", next, true); code != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval with a second operator present: %d %s", code, body)
	}
}

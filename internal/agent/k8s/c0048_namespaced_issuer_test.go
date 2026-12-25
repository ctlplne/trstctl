// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// C0048: the approver never decides for a CSR whose own annotations pick a
// namespaced Issuer; it stays pending for a Kubernetes approver.
func TestC0048ApproverSkipsCSRsThatPickANamespacedIssuer(t *testing.T) {
	asked := false
	c := (&IssuerController{group: "trstctl.com"}).WithCSRApprover(ApproverFunc(func(context.Context, []byte, time.Duration) (ApprovalDecision, error) {
		asked = true
		return ApprovalDecision{Allowed: true}, nil
	}))
	csr := map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{
			"trstctl.com/issuer-kind": "Issuer", "trstctl.com/issuer-namespace": "team-a"}},
		"spec": map[string]any{"signerName": "trstctl.com/pki", "request": "AAAA"},
	}
	issuers := map[string]issuerConfig{"team-a/pki": {}}
	signed, _, err := c.syncKubernetesCSR(context.Background(), csr, issuers, nil)
	if err != nil || signed || asked {
		t.Fatalf("signed=%v asked=%v err=%v; want the approver to leave a namespaced-issuer CSR alone", signed, asked, err)
	}
}

// TestC0048UsagesReachTheSigner proves spec.usages is sent to the evaluate and
// issue routes, and that it changes the idempotency key.
func TestC0048UsagesReachTheSigner(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		_, _ = w.Write([]byte(`{"allowed":true,"certificate":"x"}`))
	}))
	defer srv.Close()
	s := NewHTTPSigner(srv.URL, srv.Client())
	ctx := withCSRUsages(context.Background(), specUsages(map[string]any{"usages": []any{"client auth"}}))
	if _, err := s.Evaluate(ctx, []byte{1}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(ctx, []byte{1}, time.Hour); err != nil {
		t.Fatal(err)
	}
	for i, b := range bodies {
		if u, _ := b["usages"].([]any); len(u) != 1 || u[0] != "client auth" {
			t.Errorf("request %d body lacks usages: %v", i, b)
		}
	}
	if signerIdempotencyKey("u", []byte{1}, time.Hour, nil, "") == signerIdempotencyKey("u", []byte{1}, time.Hour, []string{"client auth"}, "") {
		t.Error("usages do not change the idempotency key")
	}
}

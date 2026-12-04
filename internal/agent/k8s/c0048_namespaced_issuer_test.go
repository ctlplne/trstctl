// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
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

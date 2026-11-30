// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
)

type managedCALeafGateService struct {
	CAHierarchyService
	issueCalls    int
	issuedRequest CAIssueLeafRequest
}

func (s *managedCALeafGateService) EvaluateLeaf(_ context.Context, _ string, id string, _ CAIssueLeafRequest) (CALeafEvaluation, error) {
	return CALeafEvaluation{Allowed: true, CAID: id}, nil
}

func (s *managedCALeafGateService) IssueLeaf(_ context.Context, _, _ string, req CAIssueLeafRequest) (CAIssuedLeaf, error) {
	s.issueCalls++
	s.issuedRequest = req
	return CAIssuedLeaf{Serial: "issued"}, nil
}

type managedCALeafPolicy struct {
	inputs []policy.Input
	allow  bool
}

func (p *managedCALeafPolicy) Evaluate(_ context.Context, input policy.Input) (policy.Decision, error) {
	p.inputs = append(p.inputs, input)
	return policy.Decision{Allow: p.allow}, nil
}

func TestManagedCALeafRequiresConfiguredIssuanceGate(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "service.example.test", DNSNames: []string{"service.example.test"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	const caID = "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		name            string
		policyAllow     bool
		requireApproval bool
		approved        bool
		wantStatus      int
		wantCalls       int
	}{
		{name: "policy denies issuance", wantStatus: http.StatusForbidden},
		{name: "approval waits for review", policyAllow: true, requireApproval: true, wantStatus: http.StatusForbidden},
		{name: "approved issuance carries exact authority", policyAllow: true, requireApproval: true, approved: true, wantStatus: http.StatusCreated, wantCalls: 1},
		{name: "policy permits issuance", policyAllow: true, wantStatus: http.StatusCreated, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &managedCALeafGateService{}
			decision := &managedCALeafPolicy{allow: tc.policyAllow}
			handler := New(nil, orchestrator.NewMemoryIdempotency(), nil,
				WithInsecureHeaderResolver(), WithCAHierarchy(service),
				WithMutationGate(MutationGate{Policy: decision, Profile: "default-tls",
					RequireApproval: tc.requireApproval, Checker: &fakeChecker{approved: tc.approved}}))
			body, err := json.Marshal(caIssueLeafJSON{
				CSRPem:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
				TTLSeconds: 3600,
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/authorities/"+caID+"/issue", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "managed-ca-gate-1")
			req.Header.Set("X-Tenant-ID", caID)
			req.Header.Set("X-Subject", "issuer-a")
			req.Header.Set("X-Roles", "admin")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != tc.wantStatus || service.issueCalls != tc.wantCalls {
				t.Fatalf("issuance admission status=%d calls=%d body=%s", response.Code, service.issueCalls, response.Body.String())
			}
			if len(decision.inputs) != 1 || decision.inputs[0].Action != policy.ActionIssue ||
				decision.inputs[0].Subject != caID || decision.inputs[0].Profile != "default-tls" {
				t.Fatalf("issuance policy input=%+v", decision.inputs)
			}
			if decision.inputs[0].Attrs["csr_sha256"] != crypto.SHA256Hex(csr) ||
				decision.inputs[0].Attrs["ttl_seconds"] != int64(3600) {
				t.Fatalf("issuance policy binding=%+v", decision.inputs[0].Attrs)
			}
			if names, ok := decision.inputs[0].Attrs["dns_names"].([]string); !ok ||
				!slices.Equal(names, []string{"service.example.test"}) {
				t.Fatalf("issuance policy names=%+v", decision.inputs[0].Attrs["dns_names"])
			}
			if tc.approved {
				issued := service.issuedRequest
				if issued.Approval == nil || issued.ApprovedCAID != caID ||
					!slices.Equal(issued.Approval.EvidenceRefs, caevent.ManagedLeafApprovalEvidence(
						crypto.SHA256Hex(csr), 3600, "default-tls", "", 0, "", caID, caID)) {
					t.Fatalf("managed CA approval binding=%+v", issued)
				}
			}
		})
	}
}

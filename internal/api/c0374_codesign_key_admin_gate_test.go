// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
)

type c0374Service struct {
	CodeSigningService
	csr, attach, detach int
	// exact reports that the service consumes single-use approvals itself.
	exact bool
}

func (s *c0374Service) KeyCertificate(context.Context, string, string) (CodeSigningKeyCertificate, error) {
	return CodeSigningKeyCertificate{}, nil
}

func (s *c0374Service) DetachKeyCertificate(context.Context, string, string, string, string) (CodeSigningKeyCertificateDetached, error) {
	s.detach++
	return CodeSigningKeyCertificateDetached{}, nil
}

func (s *c0374Service) KeyAdminApprovalEnforced() bool { return s.exact }

func (s *c0374Service) KeyCSR(context.Context, string, string, string, CodeSigningKeyCSRRequest, string) ([]byte, error) {
	s.csr++
	return []byte("csr"), nil
}

func (s *c0374Service) AttachKeyCertificate(context.Context, string, string, string, string, string) (CodeSigningKeyCertificate, error) {
	s.attach++
	return CodeSigningKeyCertificate{}, nil
}

type c0374Policy struct {
	allow  bool
	inputs []policy.Input
}

func (p *c0374Policy) Evaluate(_ context.Context, in policy.Input) (policy.Decision, error) {
	p.inputs = append(p.inputs, in)
	return policy.Decision{Allow: p.allow}, nil
}

// TestC0374CodeSigningKeyAdminHonorsPolicyAndDualControl proves the key CSR and
// certificate-attach routes consult the code_sign policy and, under dual
// control, need keys:approve, as /sign's gate does.
func TestC0374CodeSigningKeyAdminHonorsPolicyAndDualControl(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	do := func(h http.Handler, method, path, roles, body string) int {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "c0374-"+roles+method+path)
		req.Header.Set("X-Tenant-ID", tenant)
		req.Header.Set("X-Subject", "signer-a")
		req.Header.Set("X-Roles", roles)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	csrPath := "/api/v1/code-signing/keys/release/csr"
	attachPath := "/api/v1/code-signing/keys/release/certificate"
	csrBody := `{"common_name":"release signer"}`
	attachBody := `{"chain_pem":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}`
	build := func(svc *c0374Service, pol *c0374Policy, requireApproval bool) http.Handler {
		g := MutationGate{RequireApproval: requireApproval, Checker: &fakeChecker{}}
		if pol != nil {
			g.Policy = pol
		}
		return New(nil, orchestrator.NewMemoryIdempotency(), nil, WithInsecureHeaderResolver(), WithRoles(authz.Role{Name: "keywriter", Permissions: []authz.Permission{authz.KeysWrite}}), WithCodeSigning(svc), WithMutationGate(g))
	}

	svc := &c0374Service{}
	pol := &c0374Policy{}
	h := build(svc, pol, false)
	if c := do(h, http.MethodPost, csrPath, "operator", csrBody); c != http.StatusForbidden || svc.csr != 0 {
		t.Fatalf("policy-denied csr: status %d calls %d", c, svc.csr)
	}
	if c := do(h, http.MethodPut, attachPath, "operator", attachBody); c != http.StatusForbidden || svc.attach != 0 {
		t.Fatalf("policy-denied attach: status %d calls %d", c, svc.attach)
	}
	if len(pol.inputs) != 2 || pol.inputs[0].Action != policy.ActionCodeSign || pol.inputs[0].Attrs["operation"] != "csr" ||
		pol.inputs[1].Attrs["operation"] != "attach_certificate" {
		t.Fatalf("policy inputs = %+v", pol.inputs)
	}

	pol.allow = true
	if c := do(h, http.MethodPost, csrPath, "operator", csrBody); c != http.StatusOK || svc.csr != 1 {
		t.Fatalf("policy-allowed csr: status %d calls %d", c, svc.csr)
	}

	// Dual control: a keys:write-only role (no keys:approve) is refused; an admin proceeds.
	svc2 := &c0374Service{}
	h2 := build(svc2, &c0374Policy{allow: true}, true)
	if c := do(h2, http.MethodPost, csrPath, "keywriter", csrBody); c != http.StatusForbidden || svc2.csr != 0 {
		t.Fatalf("dual-control csr without approver: status %d calls %d", c, svc2.csr)
	}
	if c := do(h2, http.MethodPut, attachPath, "keywriter", attachBody); c != http.StatusForbidden || svc2.attach != 0 {
		t.Fatalf("dual-control attach without approver: status %d calls %d", c, svc2.attach)
	}
	if c := do(h2, http.MethodPost, csrPath, "admin", csrBody); c != http.StatusOK || svc2.csr != 1 {
		t.Fatalf("dual-control csr with approver: status %d calls %d", c, svc2.csr)
	}

	// A service that consumes an exact single-use approval for each command
	// takes over dual control: the route no longer asks for keys:approve, and
	// removal goes through the same policy gate.
	svc3 := &c0374Service{exact: true}
	pol3 := &c0374Policy{allow: true}
	h3 := build(svc3, pol3, true)
	if c := do(h3, http.MethodPost, csrPath, "keywriter", csrBody); c != http.StatusOK || svc3.csr != 1 {
		t.Fatalf("csr with service-side approval: status %d calls %d", c, svc3.csr)
	}
	if c := do(h3, http.MethodDelete, attachPath, "keywriter", ""); c != http.StatusOK || svc3.detach != 1 ||
		pol3.inputs[len(pol3.inputs)-1].Attrs["operation"] != "detach_certificate" {
		t.Fatalf("detach with service-side approval: status %d calls %d", c, svc3.detach)
	}
	pol3.allow = false
	if c := do(h3, http.MethodDelete, attachPath, "operator", ""); c != http.StatusForbidden || svc3.detach != 1 {
		t.Fatalf("policy-denied detach: status %d calls %d", c, svc3.detach)
	}
}

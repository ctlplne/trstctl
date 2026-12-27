// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/server"
)

// Before the directory is switched on, the provider can see who would be locked out: everybody
// with a grant and no active account under that identifier or subject.
func TestDirectoryReadinessListsGrantHoldersWithoutAnAccount(t *testing.T) {
	ctx := t.Context()
	st, log, sink := isolatedProviderFixture(t)
	customer := CustomerID("readiness-customer")
	srv, err := server.Build(ctx, server.Deps{Store: st, Log: log, EnablePolicyGate: true,
		ProviderHandlerFactory: func(*orchestrator.Orchestrator, api.ProviderTenantServices) (http.Handler, error) {
			return NewHandler(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Access: NewPGAccessStore(st),
				Authenticator: stubAuth{accept: templateOperatorCredential}, Delegations: fullyDelegated("op-1", customer)}), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(t.Context()) })
	h := srv.Handler()
	if rec := templateRequest(t, h, http.MethodPost, "/provider/v1/tenants", "readiness",
		ProvisionRequest{Slug: "readiness-customer", Name: "Readiness"}); rec.Code != http.StatusCreated {
		t.Fatalf("customer = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := sink.Append(ctx, "readiness-grant", EventDelegationGranted, customer, AuthorityEvent{
		Delegations: []DelegationMutation{{OperatorID: "idp-subject-omar", CustomerID: customer, Operation: OpRead, GrantedBy: "test"}},
		Audit:       AuditEvent{Type: EventDelegationGranted, TenantID: customer, At: time.Now().UTC()}, EffectiveAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	rec := templateRequest(t, h, http.MethodGet, "/provider/v1/directory/readiness", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"operator_id":"idp-subject-omar"`) ||
		!strings.Contains(rec.Body.String(), `"directory_connected":false`) {
		t.Fatalf("readiness = %d %s", rec.Code, rec.Body.String())
	}
	var out bytes.Buffer
	if err := printDirectoryCheck(ctx, st, &out); err != nil || !strings.Contains(out.String(), "idp-subject-omar  (customers: 1)") {
		t.Fatalf("host check = %v %q", err, out.String())
	}
}

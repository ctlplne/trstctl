// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

// TestC0231OffboardUnregisteredDeletesBillingCompany proves the metadata-only offboard of
// a never-enrolled customer removes its provider_billing_companies mapping, so the
// mapping is not inherited by a customer later provisioned under the same slug.
func TestC0231OffboardUnregisteredDeletesBillingCompany(t *testing.T) {
	st, log, sink := authorityReplayFixture(t, events.WithRequiredPrivacyEventPolicies())
	ctx := t.Context()
	id := CustomerID("c0231-billing-company")
	now := time.Now().UTC()
	tenant := Tenant{ID: id, Slug: "c0231-billing-company", Name: "Unenrolled customer", Status: TenantActive, CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(ctx, "provision", AuditTenantProvisioned, id, AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Append(ctx, "grant", EventDelegationGranted, id, AuthorityEvent{
		Delegation: &DelegationMutation{OperatorID: "op-1", CustomerID: id, Operation: OpOffboard, GrantedBy: "admin"}, EffectiveAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Append(ctx, "map", EventTenantBillingCompanySet, id, AuthorityEvent{
		BillingCompany: &BillingCompany{TenantID: id, TargetID: "psa", ExternalCompanyID: "42", MappedBy: "admin"}, EffectiveAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		n := 0
		if err := st.WithTenant(ctx, id, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM provider_billing_companies WHERE tenant_id = $1`, id).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 1 {
		t.Fatalf("fixture did not project the billing company mapping")
	}
	runtime := NewAuthorityRuntime(st, log)
	projector := projections.New(st, runtime.ProjectionOptions...)
	orch := orchestrator.NewOrchestrator(log, st, nil, orchestrator.WithProjector(projector))
	offboarding := NewTenantOffboarder(st, log, orch, runtime.Mutations)
	handler := NewHandler(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: runtime.Mutations,
		Idempotency: orchestrator.NewIdempotency(st), Authenticator: authorityAuthenticator{}, Delegations: NewPGDelegationSource(st),
		Offboarding: offboarding})
	r := httptest.NewRequest(http.MethodPost, "/provider/v1/tenants/"+id+"/offboard", strings.NewReader(`{}`))
	r.Header.Set("Authorization", "Bearer requester")
	r.Header.Set("Idempotency-Key", "erase-c0231")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("offboard=%d %s", w.Code, w.Body.String())
	}
	if n := count(); n != 0 {
		t.Fatalf("offboard left %d provider_billing_companies rows for the erased customer", n)
	}
}

// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
)

// TestC0038UndelegatedOperatorBindsNoCustomerReceipt proves a Provider operator with no
// delegation on a customer cannot bind an idempotency row in that customer's partition
// (or in a tenant that does not exist), and that a non-UUID customer segment is a fixed
// 400 that never reaches the datastore (C0228).
func TestC0038UndelegatedOperatorBindsNoCustomerReceipt(t *testing.T) {
	st, log, sink := authorityReplayFixture(t, events.WithRequiredPrivacyEventPolicies())
	ctx := t.Context()
	id := CustomerID("c0038-customer")
	now := time.Now().UTC()
	tenant := Tenant{ID: id, Slug: "c0038-customer", Name: "Customer", Status: TenantActive, CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(ctx, "provision", AuditTenantProvisioned, id, AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Append(ctx, "grant", EventDelegationGranted, id, AuthorityEvent{
		Delegation: &DelegationMutation{OperatorID: "op-1", CustomerID: id, Operation: OpSuspend, GrantedBy: "admin"}, EffectiveAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	runtime := NewAuthorityRuntime(st, log)
	handler := NewHandler(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: runtime.Mutations,
		Idempotency: orchestrator.NewIdempotency(st), Authenticator: authorityAuthenticator{}, Delegations: NewPGDelegationSource(st)})
	post := func(bearer, tenantSegment, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/provider/v1/tenants/"+tenantSegment+"/suspend", strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	receipts := func(tenantID string) int {
		n := 0
		if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM idempotency_keys WHERE tenant_id = $1`, tenantID).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}

	stranger := uuid.NewSHA1(uuid.NameSpaceOID, []byte("c0038-nonexistent")).String()
	for _, tc := range []struct{ name, bearer, segment string }{
		{"undelegated operator on a real customer", "approver-a", id},
		{"delegated operator elsewhere on an unknown tenant", "requester", stranger},
	} {
		w := post(tc.bearer, tc.segment, "c0038-key-"+tc.bearer)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s: HTTP %d %s, want 403", tc.name, w.Code, w.Body.String())
		}
		if n := receipts(tc.segment); n != 0 {
			t.Fatalf("%s: %d idempotency rows bound in the named tenant's partition", tc.name, n)
		}
	}

	w := post("requester", "not-a-uuid';--", "c0038-bad-id")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "customer_identifier_invalid") ||
		strings.Contains(w.Body.String(), "SQLSTATE") || strings.Contains(w.Body.String(), "store:") {
		t.Fatalf("non-UUID customer segment: HTTP %d %s", w.Code, w.Body.String())
	}
}

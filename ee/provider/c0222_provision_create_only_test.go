// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"testing"
)

// TestC0222ProvisionIsCreateOnly proves Provision on an existing customer never rewrites
// its registry row back to active: a suspended customer stays suspended (the resume grant
// is the only way back), and an identical request on an active customer is an idempotent
// hit returning the existing row.
func TestC0222ProvisionIsCreateOnly(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	svc := NewService(Config{License: providerLicense(t, 10), Store: store, Audit: &captureAudit{}, Clock: fixedClock(),
		Delegations: fullyDelegated("op-1", CustomerID("acme"))})
	op := providerOperator("op-1")

	first, err := svc.Provision(ctx, op, ProvisionRequest{Slug: "acme", Name: "Acme"})
	if err != nil {
		t.Fatal(err)
	}
	again, err := svc.Provision(ctx, op, ProvisionRequest{Slug: "ACME", Name: "Acme"})
	if err != nil || again.ID != first.ID || !again.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("identical re-provision = %+v %v, want the existing row", again, err)
	}
	if _, err := svc.Provision(ctx, op, ProvisionRequest{Slug: "acme", Name: "Renamed"}); !errors.Is(err, ErrTenantStateConflict) {
		t.Fatalf("re-provision with a different name = %v, want ErrTenantStateConflict", err)
	}
	if err := svc.Suspend(ctx, op, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Provision(ctx, op, ProvisionRequest{Slug: "acme", Name: "Acme"}); !errors.Is(err, ErrTenantStateConflict) {
		t.Fatalf("re-provision of a suspended customer = %v, want ErrTenantStateConflict", err)
	}
	got, err := store.Tenant(ctx, first.ID)
	if err != nil || got.Status != TenantSuspended {
		t.Fatalf("suspended customer after re-provision = %+v %v, want still suspended", got, err)
	}
}

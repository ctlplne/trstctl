// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/uncertain"
)

// A claimed tenant refuses the release class until it allows it; the provider
// then lists and asks, but the tenant's own approval rule still decides.
func TestProviderUncertainDeliveryNeedsTheReleaseClassOnAClaimedTenant(t *testing.T) {
	st, log, sink := authorityReplayFixture(t)
	customer := CustomerID("release-class")
	projectTenantFixture(t, st, Tenant{ID: customer, Slug: "release-class", Name: "release-class", Status: TenantActive})
	registerCoreCustomerFixture(t, st, log, customer)
	actor := Operator{ID: "op-1", Email: "op@provider.example", MFA: true, Role: OperatorAdmin}
	s := NewService(Config{
		License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Clock: fixedClock(),
		Delegations: fullyDelegated("op-1", customer), TenantPermissions: NewPGStore(st),
	})
	ctx := ContextWithMutationKey(context.Background(), "release-class-key")

	// No service attached: an allowed caller still gets the clear unavailable answer.
	if _, err := s.ListTenantUncertainDeliveries(ctx, actor, customer, "", 10); !errors.Is(err, ErrUncertainDeliveriesUnavailable) {
		t.Fatalf("unclaimed list without a service = %v, want unavailable", err)
	}

	now := time.Now().UTC()
	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return st.ApplyTenantMemberUpsertedTx(ctx, tx, corestore.TenantMember{TenantID: customer, Subject: "alice",
			Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListTenantUncertainDeliveries(ctx, actor, customer, "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatalf("claimed list = %v, want refusal", err)
	}
	if _, err := s.RequestTenantUncertainRelease(ctx, actor, customer, "1", uncertain.ReleaseInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("claimed release request = %v, want refusal", err)
	}

	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return st.ApplyProviderPermissionsSetTx(ctx, tx, corestore.ProviderPermissions{TenantID: customer,
			Operations: map[string]string{"release": "allow"}, SetBy: "alice", SetAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListTenantUncertainDeliveries(ctx, actor, customer, "", 10); !errors.Is(err, ErrUncertainDeliveriesUnavailable) {
		t.Fatalf("allowed list = %v, want to pass the permission check and reach the service", err)
	}
}

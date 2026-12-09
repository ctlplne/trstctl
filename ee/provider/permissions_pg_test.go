// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	corestore "trstctl.com/trstctl/internal/store"
)

func customerEventCount(t *testing.T, log *events.Log, tenantID, typ string) int {
	t.Helper()
	n := 0
	if err := log.Replay(context.Background(), 0, func(e events.Event) error {
		if e.TenantID == tenantID && e.Type == typ {
			n++
		}
		return nil
	}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	return n
}

// The customer's permissions, read from the real read model, enforced at the
// authorize chokepoint, with the refusal and the read left in the customer's
// own event history.
func TestCustomerPermissionsEnforcedFromTheReadModel(t *testing.T) {
	st, log, sink := isolatedProviderFixture(t)
	customer := CustomerID("perm-e2e")
	projectTenantFixture(t, st, Tenant{ID: customer, Slug: "perm-e2e", Name: "perm-e2e", Status: TenantActive})
	registerCoreCustomerFixture(t, st, log, customer)
	actor := Operator{ID: "op-1", Email: "op@provider.example", MFA: true, Role: OperatorAdmin}
	s := NewService(Config{
		License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Clock: fixedClock(),
		Delegations: fullyDelegated("op-1", customer), TenantPermissions: NewPGStore(st),
	})
	ctx := ContextWithMutationKey(context.Background(), "perm-e2e-key")

	// Unclaimed: the provider may do everything.
	for _, class := range []PermissionClass{ClassOffboard, ClassExport, ClassEnroll} {
		if err := s.authorize(ctx, actor, customer, OpProvision, class); err != nil {
			t.Fatalf("unclaimed tenant, %s: %v", class, err)
		}
	}

	// The tenant gains its first member: export, enroll and offboard now refuse.
	now := time.Now().UTC()
	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return st.ApplyTenantMemberUpsertedTx(ctx, tx, corestore.TenantMember{TenantID: customer, Subject: "alice",
			Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	for _, class := range []PermissionClass{ClassOffboard, ClassExport, ClassEnroll} {
		if err := s.authorize(ctx, actor, customer, OpProvision, class); !errors.Is(err, ErrForbidden) {
			t.Fatalf("claimed tenant, %s = %v, want refusal", class, err)
		}
	}
	if err := s.authorize(ctx, actor, customer, OpRead, ClassRead); err != nil {
		t.Fatalf("claimed tenant read: %v", err)
	}
	if n := customerEventCount(t, log, customer, AuditProviderActionRefused); n != 3 {
		t.Fatalf("refusal records in the customer's history = %d, want 3", n)
	}

	// The tenant allows offboard; export stays refused.
	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return st.ApplyProviderPermissionsSetTx(ctx, tx, corestore.ProviderPermissions{TenantID: customer,
			Operations: map[string]string{"offboard": "allow", "read": "refuse"}, SetBy: "alice", SetAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.authorize(ctx, actor, customer, OpOffboard, ClassOffboard); err != nil {
		t.Fatalf("offboard after the tenant allowed it: %v", err)
	}
	if err := s.authorize(ctx, actor, customer, OpProvision, ClassExport); !errors.Is(err, ErrForbidden) {
		t.Fatalf("export = %v, want still refused", err)
	}
	if _, err := s.DirectTenantSnapshot(ctx, actor, customer); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a read the tenant refused = %v", err)
	}

	// Allow reads again: the snapshot is served and recorded once in five minutes.
	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return st.ApplyProviderPermissionsSetTx(ctx, tx, corestore.ProviderPermissions{TenantID: customer,
			Operations: map[string]string{"read": "allow"}, SetBy: "alice", SetAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := s.DirectTenantSnapshot(context.Background(), actor, customer); err != nil {
			t.Fatalf("snapshot %d: %v", i, err)
		}
	}
	if n := customerEventCount(t, log, customer, AuditProviderTenantRead); n != 1 {
		t.Fatalf("read records = %d, want exactly 1 for three reads", n)
	}
}

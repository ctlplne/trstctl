// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	corestore "trstctl.com/trstctl/internal/store"
)

type failingSink struct{}

func (failingSink) Append(context.Context, string, string, string, AuthorityEvent) (eventspec.Event, error) {
	return eventspec.Event{}, errors.New("history is not writable")
}

func customerDelegationEvents(t *testing.T, log *events.Log, customer string) []AuthorityEvent {
	t.Helper()
	var out []AuthorityEvent
	if err := log.Replay(context.Background(), 0, func(e events.Event) error {
		if e.TenantID != customer || (e.Type != EventDelegationGranted && e.Type != EventDelegationRevoked) {
			return nil
		}
		var payload AuthorityEvent
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return err
		}
		out = append(out, payload)
		return nil
	}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	return out
}

// Every delegation grant and revoke is an event in the CUSTOMER's own history
// that names the operator, the delegated operations and who granted them, on a
// tenant that is claimed and on one that is not. The event is the authority
// row, so a grant whose record cannot be written does not exist.
func TestDelegationChangesAreInTheCustomersHistory(t *testing.T) {
	st, log, sink := isolatedProviderFixture(t)
	customer := CustomerID("deleg-history")
	projectTenantFixture(t, st, Tenant{ID: customer, Slug: "deleg-history", Name: "deleg-history", Status: TenantActive})
	registerCoreCustomerFixture(t, st, log, customer)
	now := time.Now().UTC()
	target := OperatorIdentity{ID: "bb5dc4af-8d53-4559-8c13-3d14170a9cb5", UserName: "worker@provider.example",
		Email: "worker@provider.example", Role: OperatorOperator, Active: true, Source: "scim:test", CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(t.Context(), "seed-target", EventOperatorUpserted, providerAuthorityTenant,
		AuthorityEvent{Operator: &target, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	admin := Operator{ID: "admin-1", Email: "admin@provider.example", MFA: true, Role: OperatorAdmin}
	newService := func(m MutationSink) *Service {
		return NewService(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: m, Access: NewPGAccessStore(st),
			Clock: fixedClock(), TenantPermissions: NewPGStore(st)})
	}
	svc := newService(sink)

	// Unclaimed customer: provisioning-time grants work and are recorded.
	ctx := ContextWithMutationKey(context.Background(), "deleg-grant-1")
	if _, err := svc.GrantDelegations(ctx, admin, target.ID, customer, []Operation{OpRead, OpSuspend}, time.Time{}); err != nil {
		t.Fatalf("grant on an unclaimed customer: %v", err)
	}
	got := customerDelegationEvents(t, log, customer)
	if len(got) != 1 || len(got[0].Delegations) != 2 {
		t.Fatalf("customer history after the grant = %+v, want one event with two delegations", got)
	}
	grant := got[0]
	if grant.Delegations[0].OperatorID != target.ID || grant.Delegations[0].GrantedBy != admin.ID || grant.Delegations[0].CustomerID != customer {
		t.Fatalf("grant names %+v, want operator %s granted by %s", grant.Delegations[0], target.ID, admin.ID)
	}
	for _, want := range []string{target.ID, "read,suspend", admin.ID, "granted"} {
		if !strings.Contains(grant.Audit.Reason, want) {
			t.Fatalf("grant reason %q does not say %q", grant.Audit.Reason, want)
		}
	}
	if grant.Audit.OperatorID != admin.ID || grant.Audit.Subject != target.ID {
		t.Fatalf("grant audit = %+v", grant.Audit)
	}

	// Revoke is recorded the same way, with the reason the admin gave.
	ctx = ContextWithMutationKey(context.Background(), "deleg-revoke-1")
	if _, err := svc.RevokeDelegations(ctx, admin, target.ID, customer, []Operation{OpSuspend}, "left the team"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	got = customerDelegationEvents(t, log, customer)
	if len(got) != 2 || got[1].Delegations[0].Operation != OpSuspend {
		t.Fatalf("customer history after the revoke = %+v", got)
	}
	for _, want := range []string{target.ID, "suspend", admin.ID, "revoked", "left the team"} {
		if !strings.Contains(got[1].Audit.Reason, want) {
			t.Fatalf("revoke reason %q does not say %q", got[1].Audit.Reason, want)
		}
	}

	// Fail closed: a sink that cannot write the customer's history leaves no
	// grant behind and no authority.
	failing := newService(failingSink{})
	ctx = ContextWithMutationKey(context.Background(), "deleg-grant-2")
	if _, err := failing.GrantDelegations(ctx, admin, target.ID, customer, []Operation{OpOffboard}, time.Time{}); err == nil {
		t.Fatal("a grant whose record could not be written succeeded")
	}
	access, err := NewPGAccessStore(st).ListOperatorAccess(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range access {
		for _, d := range row.Delegations {
			if d.Operation == OpOffboard {
				t.Fatalf("a grant that could not be recorded left authority behind: %+v", d)
			}
		}
	}
	// No mutation sink at all is refused too, not panicked on.
	if _, err := newService(nil).GrantDelegations(ContextWithMutationKey(context.Background(), "deleg-grant-3"), admin, target.ID, customer, []Operation{OpRead}, time.Time{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("grant with no sink = %v, want a refusal", err)
	}

	// A claimed customer that refuses every class still records and still lets
	// an administrator manage the provider's own staff: delegation is not the
	// customer's data, and the customer's classes gate each use of it.
	claim := time.Now().UTC()
	if err := st.WithTenant(t.Context(), customer, func(tx pgx.Tx) error {
		return st.ApplyTenantMemberUpsertedTx(t.Context(), tx, corestore.TenantMember{TenantID: customer, Subject: "alice",
			Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: claim, UpdatedAt: claim, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	ctx = ContextWithMutationKey(context.Background(), "deleg-grant-4")
	if _, err := svc.GrantDelegations(ctx, admin, target.ID, customer, []Operation{OpOffboard}, time.Time{}); err != nil {
		t.Fatalf("grant on a claimed customer: %v", err)
	}
	if n := len(customerDelegationEvents(t, log, customer)); n != 3 {
		t.Fatalf("customer history holds %d delegation events, want 3", n)
	}
	// The grant gives the operator no more than the customer allows: offboard
	// is still refused by the customer's own permissions at use.
	svc2 := NewService(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Access: NewPGAccessStore(st),
		Clock: fixedClock(), TenantPermissions: NewPGStore(st), Delegations: fullyDelegated(target.ID, customer)})
	if err := svc2.authorize(context.Background(), Operator{ID: target.ID, MFA: true, Role: OperatorOperator}, customer, OpOffboard, ClassOffboard); !errors.Is(err, ErrForbidden) {
		t.Fatalf("delegated offboard on a claimed customer that has not allowed it = %v, want a refusal", err)
	}
}

// Listing is governed by the delegation filter alone: a customer that refuses
// the read class does not vanish from the operator's list, and an operator
// sees nothing it is not delegated.
func TestListTenantsIsDelegationFilteredAndNotACustomerClass(t *testing.T) {
	st, log, sink := isolatedProviderFixture(t)
	mine, other := CustomerID("list-mine"), CustomerID("list-other")
	for _, id := range []string{mine, other} {
		projectTenantFixture(t, st, Tenant{ID: id, Slug: id[:8], Name: id, Status: TenantActive})
		registerCoreCustomerFixture(t, st, log, id)
	}
	now := time.Now().UTC()
	if err := st.WithTenant(t.Context(), mine, func(tx pgx.Tx) error {
		if err := st.ApplyTenantMemberUpsertedTx(t.Context(), tx, corestore.TenantMember{TenantID: mine, Subject: "alice",
			Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1}); err != nil {
			return err
		}
		return st.ApplyProviderPermissionsSetTx(t.Context(), tx, corestore.ProviderPermissions{TenantID: mine,
			Operations: map[string]string{"read": "refuse"}, SetBy: "alice", SetAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	svc := NewService(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Clock: fixedClock(),
		Delegations: fullyDelegated("op-1", mine), TenantPermissions: NewPGStore(st)})
	got, err := svc.ListTenants(t.Context(), Operator{ID: "op-1", MFA: true, Role: OperatorOperator})
	if err != nil || len(got) != 1 || got[0].ID != mine {
		t.Fatalf("ListTenants = %+v, %v; want only the delegated customer, even though it refuses read", got, err)
	}
}

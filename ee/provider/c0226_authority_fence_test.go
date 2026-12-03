// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
)

// raceUnderFence starts command while the test holds the Provider authority fence, lets it
// reach the fence, commits the racing event inside the fence, then releases it. A command
// that read its state before taking the fence acts on a stale snapshot; one that reads
// under the fence sees the racing event.
func raceUnderFence(t *testing.T, sink *EventMutationSink, command func(context.Context) error, race func(context.Context) error) error {
	t.Helper()
	var (
		wg  sync.WaitGroup
		got error
	)
	err := sink.withMutationFence(t.Context(), func(fenced context.Context) error {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got = command(ContextWithMutationKey(t.Context(), "race-command-key"))
		}()
		time.Sleep(400 * time.Millisecond) // the command is now read-and-waiting or waiting
		return race(fenced)
	})
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	return got
}

// TestC0226SetOperatorRoleCannotReactivateARacingOffboard proves a role change that races
// a SCIM deprovision does not restore the offboarded operator from a stale snapshot.
func TestC0226SetOperatorRoleCannotReactivateARacingOffboard(t *testing.T) {
	st, log, sink := authorityReplayFixture(t, events.WithRequiredPrivacyEventPolicies())
	ctx := t.Context()
	now := time.Now().UTC()
	access := NewPGAccessStore(st)
	operator := OperatorIdentity{ID: "op-leaver", ExternalID: "ext-leaver", UserName: "leaver@example.test",
		Email: "leaver@example.test", Role: OperatorOperator, Active: true, Source: "scim", CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(ctx, "c0226-upsert", EventOperatorUpserted, providerAuthorityTenant,
		AuthorityEvent{Operator: &operator, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	svc := NewService(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Access: access, Mutations: sink,
		Delegations: NewPGDelegationSource(st), Clock: func() time.Time { return time.Now().UTC() }})
	_ = log
	admin := providerOperator("admin-1")

	err := raceUnderFence(t, sink,
		func(c context.Context) error {
			_, err := svc.SetOperatorRole(c, admin, operator.ID, OperatorAdmin)
			return err
		},
		func(fenced context.Context) error {
			off := operator
			off.Active, off.DeprovisionedAt, off.UpdatedAt = false, time.Now().UTC(), time.Now().UTC()
			_, err := sink.Append(fenced, "c0226-offboard", EventOperatorOffboarded, providerAuthorityTenant,
				AuthorityEvent{Operator: &off, EffectiveAt: off.UpdatedAt})
			return err
		})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("SetOperatorRole after a racing offboard = %v, want ErrForbidden", err)
	}
	got, err := access.ResolveOperator(ctx, operator.ID)
	if err != nil || got.Active || got.DeprovisionedAt.IsZero() {
		t.Fatalf("operator after the race = %+v %v, want still offboarded", got, err)
	}
}

// TestC0229ConsentCannotEraseARacingDenial proves an approval that races a denial reads the
// grant under the fence and is refused, instead of overwriting the denial.
func TestC0229ConsentCannotEraseARacingDenial(t *testing.T) {
	st, _, sink := authorityReplayFixture(t, events.WithRequiredPrivacyEventPolicies())
	ctx := t.Context()
	customer := CustomerID("c0229-customer")
	now := time.Now().UTC()
	tenant := Tenant{ID: customer, Slug: "c0229-customer", Name: "Customer", Status: TenantActive, CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(ctx, "provision", AuditTenantProvisioned, customer, AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	grant := BreakGlassGrant{ID: "grant-c0229", TenantID: customer, OperatorID: "requester", OperatorEmail: "r@example.test",
		Reason: "incident", RequestedAt: now, ExpiresAt: now.Add(time.Hour)}
	if _, err := sink.Append(ctx, "c0229-request", AuditBreakGlassRequested, customer, AuthorityEvent{Grant: &grant, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	approver := providerOperator("approver-a")
	svc := NewService(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink,
		Delegations: fullyDelegated("approver-a", customer), Clock: func() time.Time { return time.Now().UTC() }})

	err := raceUnderFence(t, sink,
		func(c context.Context) error {
			_, err := svc.ConsentBreakGlass(c, approver, customer, grant.ID, true)
			return err
		},
		func(fenced context.Context) error {
			denied := grant
			denied.DeniedAt, denied.DeniedBy = time.Now().UTC(), "approver-b"
			_, err := sink.Append(fenced, "c0229-deny", AuditBreakGlassDenied, customer, AuthorityEvent{Grant: &denied, EffectiveAt: denied.DeniedAt})
			return err
		})
	if !errors.Is(err, ErrBreakGlassAlreadyResolved) {
		t.Fatalf("ConsentBreakGlass after a racing denial = %v, want ErrBreakGlassAlreadyResolved", err)
	}
	got, err := NewPGStore(st).BreakGlassGrant(ctx, grant.ID)
	if err != nil || got.DeniedAt.IsZero() || !got.ConsentedAt.IsZero() {
		t.Fatalf("grant after the race = %+v %v, want denied and not consented", got, err)
	}
}

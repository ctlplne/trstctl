// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Reads that a flow names travel with the first one, each answers what the function reads on
// its own, and nothing is answered from before a write of the same flow.
func TestUpcomingReadsTravelTogether(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(t.Context(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tenant = "5a000000-0000-4000-8000-0000000000a1"
	owner := store.Owner{ID: uuid(tenant, 1), TenantID: tenant, Kind: store.OwnerTeam, Name: "Web", CreatedAt: time.Now().UTC().Truncate(time.Microsecond)}
	identity := store.Identity{ID: uuid(tenant, 2), TenantID: tenant, Kind: store.KindX509Certificate, Name: "a.example.test", OwnerID: owner.ID,
		Status: "requested", Attributes: []byte(`{"dns": ["a.example.test"], "note": "Zoë"}`), CreatedAt: time.Now().UTC().Truncate(time.Microsecond)}
	if err := s.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
		if err := s.ApplyOwnerCreatedTx(t.Context(), tx, owner); err != nil {
			return err
		}
		return s.ApplyIdentityCreatedTx(t.Context(), tx, identity)
	}); err != nil {
		t.Fatal(err)
	}
	alone, err := s.GetIdentity(t.Context(), tenant, identity.ID)
	if err != nil {
		t.Fatal(err)
	}

	tracer.take()
	ctx := s.WithUpcomingReads(t.Context(), tenant, store.OwnerRead(tenant, owner.ID), store.IdentityRead(tenant, identity.ID).Times(2),
		store.IdentityTerminalStateRead(tenant, identity.ID), store.IdentityTransitionsRead(tenant, identity.ID))
	got, err := s.GetOwner(ctx, tenant, owner.ID)
	if err != nil || got.Name != "Web" {
		t.Fatalf("owner = %+v, %v", got, err)
	}
	for range 2 {
		if along, err := s.GetIdentity(ctx, tenant, identity.ID); err != nil || !reflect.DeepEqual(along, alone) {
			t.Fatalf("identity that came along = %+v, %v; want %+v", along, err, alone)
		}
	}
	if _, _, found, err := s.IdentityTerminalState(ctx, tenant, identity.ID); err != nil || found {
		t.Fatalf("terminal state = %v, %v; want none", found, err)
	}
	if transitions, err := s.IdentityTransitions(ctx, tenant, identity.ID); err != nil || len(transitions) != 0 {
		t.Fatalf("transitions = %v, %v; want none", transitions, err)
	}
	if sent := tracer.take(); len(sent) != 1 {
		t.Fatalf("five reads took %d round trips: %q", len(sent), sent)
	}
	// A third read was not announced, so it is made.
	if _, err := s.GetIdentity(ctx, tenant, identity.ID); err != nil {
		t.Fatal(err)
	}
	if sent := tracer.take(); len(sent) != 1 {
		t.Fatalf("a read that was not named took %d round trips", len(sent))
	}

	// What the flow writes shows in what it reads next, in a nested flow and in its parent.
	outer := s.WithUpcomingReads(t.Context(), tenant, store.IdentityRead(tenant, identity.ID).Times(3))
	inner := s.WithUpcomingReads(outer, tenant, store.IdentityRead(tenant, identity.ID).Times(3))
	for _, flow := range []context.Context{outer, inner} {
		if before, err := s.GetIdentity(flow, tenant, identity.ID); err != nil || before.Status != "requested" {
			t.Fatalf("before the change: %+v, %v", before, err)
		}
	}
	if err := s.WithTenant(inner, tenant, func(tx pgx.Tx) error {
		return s.SetIdentityStatusTx(inner, tx, tenant, identity.ID, "issued")
	}); err != nil {
		t.Fatal(err)
	}
	for name, flow := range map[string]context.Context{"parent": outer, "nested": inner} {
		if after, err := s.GetIdentity(flow, tenant, identity.ID); err != nil || after.Status != "issued" {
			t.Fatalf("%s flow after the change: %+v, %v", name, after, err)
		}
	}
}

// A read that fails on the server does not take the ones it travelled with down, and whoever
// makes it sees its own error.
func TestAnUpcomingReadThatFailsStaysItsOwn(t *testing.T) {
	s := newStore(t)
	const tenant = "5a000000-0000-4000-8000-0000000000a2"
	owner := store.Owner{ID: uuid(tenant, 1), TenantID: tenant, Kind: store.OwnerTeam, Name: "Web", CreatedAt: time.Now().UTC()}
	if err := s.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error { return s.ApplyOwnerCreatedTx(t.Context(), tx, owner) }); err != nil {
		t.Fatal(err)
	}
	ctx := s.WithUpcomingReads(t.Context(), tenant, store.OwnerRead(tenant, owner.ID), store.IdentityRead(tenant, "not-an-id"), store.ControlPlaneKeygenRead(tenant))
	if got, err := s.GetOwner(ctx, tenant, owner.ID); err != nil || got.Name != "Web" {
		t.Fatalf("owner = %+v, %v", got, err)
	}
	if _, err := s.GetIdentity(ctx, tenant, "not-an-id"); err == nil {
		t.Fatal("a read with a malformed identifier found something")
	}
	if _, found, err := s.ControlPlaneKeygenFor(ctx, tenant); err != nil || found {
		t.Fatalf("the read after it: %v, %v", found, err)
	}
}

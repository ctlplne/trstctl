// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

const tenantKeyDomainLockName = "tenant-key-domain\x1f"

// An operation that says it holds its key domain gets the lock and the domain with its
// admission, keeps the lock until it ends, and waits for nobody who changes the domain.
func TestAnOperationTakesItsKeyDomainAlong(t *testing.T) {
	s, trace := tracedStore(t)
	seedTwoTenants(t, s)
	if err := withKeyStateOwnerTenantTx(t.Context(), s, tenantA, func(owned context.Context, tx pgx.Tx) error {
		return s.ApplyTenantKeyDomainSnapshotTx(owned, tx, tenantKeyDomainFixture(tenantA))
	}); err != nil {
		t.Fatal(err)
	}
	changer, err := s.SystemPool().Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer changer.Release()
	tryExclusive := func() (free bool) {
		t.Helper()
		if err := changer.QueryRow(t.Context(), `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, tenantKeyDomainLockName+tenantA).Scan(&free); err != nil {
			t.Fatal(err)
		}
		return free
	}
	release := func() {
		t.Helper()
		if _, err := changer.Exec(t.Context(), `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, tenantKeyDomainLockName+tenantA); err != nil {
			t.Fatal(err)
		}
	}
	read := func(ctx context.Context) {
		t.Helper()
		if err := s.WithTenantKeyDomainSharedDeployment(ctx, tenantA, func(domain *store.TenantKeyDomain, _ *store.DeploymentKEKDomain) error {
			if domain == nil || domain.DomainID != tenantKeyDomainFixture(tenantA).DomainID {
				t.Errorf("the operation got domain %+v", domain)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	trace.take()
	ctx, end, err := s.BeginTenantService(store.WithKeyDomainAhead(t.Context()), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	read(ctx)
	if sent := trace.take(); len(sent) != 1 {
		t.Fatalf("admission and key domain took %d round trips: %q", len(sent), sent)
	}
	if tryExclusive() {
		t.Fatal("the key domain could be changed during the operation")
	}
	trace.take()
	read(ctx) // a second user of the domain reads it for itself
	if sent := trace.take(); len(sent) == 0 {
		t.Fatal("the domain that came along was given twice")
	}
	if tryExclusive() {
		t.Fatal("the second user's end gave the operation's lock away")
	}
	trace.take()
	end()
	if sent := trace.take(); len(sent) != 1 {
		t.Fatalf("the operation's end took %d round trips: %q", len(sent), sent)
	}
	if !tryExclusive() {
		t.Fatal("the operation ended and still holds its key domain")
	}

	// Somebody changes the domain now. The admission does not wait for that; the operation
	// waits where it needs the domain.
	began := time.Now()
	busy, endBusy, err := s.BeginTenantService(store.WithKeyDomainAhead(t.Context()), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer endBusy()
	if waited := time.Since(began); waited > 5*time.Second {
		t.Fatalf("the admission waited %s for the change of the domain", waited)
	}
	got := make(chan struct{})
	go func() { defer close(got); read(busy) }()
	select {
	case <-got:
		t.Fatal("the operation read the domain while it was being changed")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case <-got:
	case <-time.After(30 * time.Second):
		t.Fatal("the operation did not go on after the change")
	}
}

// The member's authority that comes along with a token is the one that MemberSessionAuthority
// reads, whatever the member's state.
func TestATokenBringsItsMembersAuthority(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Microsecond)
	tokens := 0
	for name, member := range map[string]*store.TenantMember{
		"nobody":   nil,
		"active":   {TenantID: tenantA, Subject: "active", Roles: []string{"operator", "viewer"}, Status: "active", CreatedAt: now, UpdatedAt: now},
		"roleless": {TenantID: tenantA, Subject: "roleless", Status: "active", CreatedAt: now, UpdatedAt: now},
	} {
		t.Run(name, func(t *testing.T) {
			tokens++
			hash := privacy.SubjectRef(tenantA, "token of "+name)
			if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
				if member != nil {
					if err := s.ApplyTenantMemberUpsertedTx(t.Context(), tx, *member); err != nil {
						return err
					}
				}
				return s.ApplyAPITokenCreatedTx(t.Context(), tx, store.APITokenRecord{ID: uuid(tenantA, 900+tokens), TenantID: tenantA,
					TokenHash: hash, Subject: name, Scopes: []string{"certs:read"}, CreatedAt: now, Origin: store.APITokenOriginAPI})
			}); err != nil {
				t.Fatal(err)
			}
			token, err := s.LookupAPITokenByHash(t.Context(), hash)
			if err != nil {
				t.Fatal(err)
			}
			roles, status, found, pending, err := s.MemberSessionAuthority(t.Context(), tenantA, name)
			if err != nil {
				t.Fatal(err)
			}
			want := &store.TokenMember{Roles: roles, Status: status, Found: found, Pending: pending}
			if !reflect.DeepEqual(token.Member, want) {
				t.Fatalf("with the token came %+v, the member's authority is %+v", token.Member, want)
			}
		})
	}
	// A row whose subject reference is of an earlier release cannot say who its member is.
	if _, err := s.SystemPool().Exec(t.Context(), `UPDATE api_tokens SET subject_ref = repeat('0', 64) WHERE tenant_id = $1 AND subject = 'active'`, tenantA); err != nil {
		t.Fatal(err)
	}
	token, err := s.LookupAPITokenByHash(t.Context(), privacy.SubjectRef(tenantA, "token of active"))
	if err != nil {
		t.Fatal(err)
	}
	if token.Member != nil {
		t.Fatalf("a token with a foreign subject reference brought %+v", token.Member)
	}
}

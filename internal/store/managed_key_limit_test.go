// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// C0080: a provider's key space is shared by every tenant, so a generation is
// admitted only while the tenant holds fewer keys there than its limit. A key
// in any state but zeroized still occupies the provider, a queued generation
// counts, a recent failure counts, and another tenant's or provider's keys do
// not.
func TestManagedKeySlotReservationCountsWhatOccupiesTheProviderC0080(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: tenant}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	key := func(tenant, provider, id, state string) {
		t.Helper()
		if _, err := s.SystemPool().Exec(ctx,
			`INSERT INTO managed_keys (tenant_id,provider,key_id,algorithm,version,state,public_der,created_at,updated_at)
			 VALUES ($1,$2,$3,'ECDSA-P256',1,$4,$5,now(),now())`, tenant, provider, id, state, []byte("public-"+id)); err != nil {
			t.Fatal(err)
		}
	}
	operation := func(tenant, provider, id, action, status string, updated time.Time) {
		t.Helper()
		var outboxID int64
		if err := s.SystemPool().QueryRow(ctx,
			`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key)
			 VALUES ($1,'managedkey.command','{}',$2) RETURNING id`, tenant, id).Scan(&outboxID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SystemPool().Exec(ctx,
			`INSERT INTO managed_key_operations
			 (tenant_id,operation_id,provider,action,key_id,algorithm,status,outbox_id,created_at,updated_at)
			 VALUES ($1,$2,$3,$4,'','ECDSA-P256',$5,$6,$7,$7)`, tenant, id, provider, action, status, outboxID, updated); err != nil {
			t.Fatal(err)
		}
	}
	reserve := func(tenant, provider string, limit int) error {
		return s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ReserveManagedKeySlotTx(ctx, tx, tenant, provider, limit, now)
		})
	}
	want := func(name string, err error, refused bool) {
		t.Helper()
		if errors.Is(err, store.ErrManagedKeyLimitReached) != refused || (!refused && err != nil) {
			t.Fatalf("%s: reservation error = %v, want refused=%t", name, err, refused)
		}
	}

	// What does not count against tenant A under tpm2.
	key(tenantA, "tpm2", "destroyed", "zeroized")
	key(tenantA, "aws-kms", "another-provider", "active")
	key(tenantB, "tpm2", "another-tenant", "active")
	operation(tenantA, "tpm2", "old-failure", "generate", "failed", now.Add(-2*time.Hour))
	operation(tenantA, "tpm2", "done", "generate", "completed", now)
	want("nothing held", reserve(tenantA, "tpm2", 1), false)

	// What does: each one alone fills a limit of one.
	for i, held := range []func(){
		func() { key(tenantA, "tpm2", "live", "active") },
		func() { key(tenantA, "tpm2", "replaced", "superseded") },
		func() { key(tenantA, "tpm2", "withdrawn", "revoked") },
		func() { operation(tenantA, "tpm2", "in-flight", "generate", "queued", now) },
		func() { operation(tenantA, "tpm2", "just-failed", "generate", "failed", now.Add(-time.Minute)) },
	} {
		want(fmt.Sprintf("before holding %d", i), reserve(tenantA, "tpm2", i+1), false)
		held()
		want(fmt.Sprintf("after holding %d", i), reserve(tenantA, "tpm2", i+1), true)
	}
	want("another tenant is unaffected", reserve(tenantB, "tpm2", 2), false)
	want("another provider is unaffected", reserve(tenantA, "aws-kms", 2), false)
	want("a limit below one admits nothing", reserve(tenantB, "aws-kms", 0), true)
}

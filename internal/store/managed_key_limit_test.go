// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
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
	operation := func(t *testing.T, tenant, provider, id, action, status string, updated time.Time) {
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
	want := func(t *testing.T, name string, err error, refused bool) {
		t.Helper()
		if errors.Is(err, store.ErrManagedKeyLimitReached) != refused || (!refused && err != nil) {
			t.Fatalf("%s: reservation error = %v, want refused=%t", name, err, refused)
		}
	}

	// What does not count against tenant A under tpm2.
	key(tenantA, "tpm2", "destroyed", "zeroized")
	key(tenantA, "aws-kms", "another-provider", "active")
	key(tenantB, "tpm2", "another-tenant", "active")
	operation(t, tenantA, "tpm2", "old-failure", "generate", "failed", now.Add(-2*time.Hour))
	operation(t, tenantA, "tpm2", "done", "generate", "completed", now)
	want(t, "nothing held", reserve(tenantA, "tpm2", 1), false)

	// What does: each one alone fills a limit of one.
	for i, held := range []func(){
		func() { key(tenantA, "tpm2", "live", "active") },
		func() { key(tenantA, "tpm2", "replaced", "superseded") },
		func() { key(tenantA, "tpm2", "withdrawn", "revoked") },
		func() { operation(t, tenantA, "tpm2", "in-flight", "generate", "queued", now) },
		func() { operation(t, tenantA, "tpm2", "just-failed", "generate", "failed", now.Add(-time.Minute)) },
	} {
		want(t, fmt.Sprintf("before holding %d", i), reserve(tenantA, "tpm2", i+1), false)
		held()
		want(t, fmt.Sprintf("after holding %d", i), reserve(tenantA, "tpm2", i+1), true)
	}
	want(t, "another tenant is unaffected", reserve(tenantB, "tpm2", 2), false)
	want(t, "another provider is unaffected", reserve(tenantA, "aws-kms", 2), false)
	want(t, "a limit below one admits nothing", reserve(tenantB, "aws-kms", 0), true)
	for _, provider := range []string{"aws-kms", "azure-key-vault", "gcp-kms", "pkcs11", "tpm2", "yubihsm2"} {
		t.Run(provider, func(t *testing.T) {
			// Only the existing tpm2 seed belongs to this tenant.
			limit := 1
			if provider == "tpm2" {
				limit++
			}
			for i, action := range []string{"revoke", "zeroize", "verify_custody"} {
				operation(t, tenantB, provider, fmt.Sprintf("%s-ignore-%d", provider, i), action, "queued", now)
			}
			operation(t, tenantB, provider, provider+"-stale", "rotate", "failed", now.Add(-2*time.Hour))
			operation(t, tenantB, provider, provider+"-finished", "rotate", "completed", now)
			want(t, "one slot available", reserve(tenantB, provider, limit), false)
			operation(t, tenantB, provider, provider+"-successor", "rotate", "queued", now.Add(-2*time.Hour))
			want(t, "pending successor holds a slot at any age", reserve(tenantB, provider, limit), true)
			operation(t, tenantB, provider, provider+"-failure", "rotate", "failed", now)
			want(t, "recent failure also counts", reserve(tenantB, provider, limit+1), true)
			want(t, "no double counting", reserve(tenantB, provider, limit+2), false)
		})
	}
}

func TestManagedKeyFailedProofRetainsTheProviderSlot(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: tenantA}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	apply := func(id, kind string, version int, payload any) error {
		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		return projections.New(s).Apply(ctx, events.Event{ID: id, TenantID: tenantA, Type: kind, SchemaVersion: version, Time: now, Data: body})
	}
	const provider = "azure-key-vault"
	cmd := projections.ManagedKeyCommand{OperationID: "failed-proof", Provider: provider, Action: "generate", Algorithm: "RSA-2048", RequestBinding: "bound-proof"}
	if err := apply("request", projections.EventManagedKeyCommandRequested, 1, cmd); err != nil {
		t.Fatal(err)
	}
	failure := map[string]any{"operation_id": cmd.OperationID, "request_binding": cmd.RequestBinding, "provider": provider, "action": cmd.Action, "error": "retry budget exhausted", "deletion_pending": true}
	if err := apply("failure", projections.EventManagedKeyCommandFailed, 2, failure); err != nil {
		t.Fatal(err)
	}
	// A later replay of an old-format failure must not release the object.
	delete(failure, "deletion_pending")
	if err := apply("repeat", projections.EventManagedKeyCommandFailed, 2, failure); err != nil {
		t.Fatal(err)
	}
	op, err := s.GetManagedKeyOperation(ctx, tenantA, cmd.OperationID)
	if err != nil || op.Status != "failed" || op.ResultState != "deletion_pending" || op.ResultKeyID != "" || len(op.PublicDER) != 0 {
		t.Errorf("failed operation lost deletion state or exposed key: state=%s err=%v", op.ResultState, err)
	}
	for limit := 1; limit <= 2; limit++ {
		err = s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ReserveManagedKeySlotTx(ctx, tx, tenantA, provider, limit, now.Add(48*time.Hour))
		})
		if limit == 1 && !errors.Is(err, store.ErrManagedKeyLimitReached) || limit == 2 && err != nil {
			t.Fatalf("48 hours later at limit %d: %v", limit, err)
		}
	}
}

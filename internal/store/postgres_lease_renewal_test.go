// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestPostgresRenewalIntentIsAtomicAndReplaySafe(t *testing.T) {
	s := newStore(t)
	resetSecretIntegrationTables(t, s)
	seedTwoTenants(t, s)
	ctx := t.Context()
	epoch, err := s.DynamicSecretTenantEpoch(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	op := store.DynamicSecretOperation{
		TenantID: tenantA, TenantEpoch: epoch, OperationID: "dynsecret-op-renew-pg", IdempotencyKey: "renew-pg",
		RequestBinding: "sha256:renew-pg", Action: "renew", LeaseID: "lease-pg", CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
		Response: []byte(`{"lease_id":"lease-pg","provider":"project","postgres_renewal_from":"2026-07-11T18:00:00Z","expires_at":"2026-07-11T18:05:00Z","hard_expires_at":"2026-07-11T18:45:00Z"}`),
	}
	key := store.PostgresRenewalCommand{TenantEpoch: epoch, OperationID: op.OperationID}.Key()
	apply := func(op store.DynamicSecretOperation, abort error) error {
		return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := s.ApplyDynamicSecretOperationRequestedTx(ctx, tx, op); err != nil {
				return err
			}
			return abort
		})
	}
	stop := errors.New("roll back the operation")
	if err := apply(op, stop); !errors.Is(err, stop) {
		t.Fatalf("forced rollback: %v", err)
	}
	if _, err := s.GetDynamicSecretOperation(ctx, tenantA, op.OperationID); !store.IsNotFound(err) {
		t.Fatalf("operation survived rollback: %v", err)
	}
	if _, err := s.GetOutboxAttemptByKey(ctx, tenantA, store.PostgresRenewalDestination, key); !store.IsNotFound(err) {
		t.Fatalf("command survived rollback: %v", err)
	}
	var id int64
	for range 2 {
		if err := apply(op, nil); err != nil {
			t.Fatal(err)
		}
		attempt, err := s.GetOutboxAttemptByKey(ctx, tenantA, store.PostgresRenewalDestination, key)
		if err != nil || attempt.ID <= 0 || attempt.Status != "pending" || (id != 0 && attempt.ID != id) {
			t.Fatalf("replay must retain one pending command: %v", err)
		}
		id = attempt.ID
	}
	if _, err := s.GetOutboxAttemptByKey(ctx, tenantB, store.PostgresRenewalDestination, key); !store.IsNotFound(err) {
		t.Fatalf("foreign outbox lookup: %v", err)
	}
	op.OperationID, op.IdempotencyKey = "legacy-pg", "legacy-key"
	op.Response = []byte(`{"lease_id":"lease-pg","provider":"project","expires_at":"2026-07-11T18:05:00Z"}`)
	if err := apply(op, nil); err != nil {
		t.Fatal(err)
	}
	key = store.PostgresRenewalCommand{TenantEpoch: epoch, OperationID: op.OperationID}.Key()
	if _, err := s.GetOutboxAttemptByKey(ctx, tenantA, store.PostgresRenewalDestination, key); !store.IsNotFound(err) {
		t.Fatalf("historical event caused a new external call: %v", err)
	}
}

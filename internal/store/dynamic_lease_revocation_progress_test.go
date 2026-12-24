// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// A lease whose revocation waits for the provider shows how often it was tried, the closed cause of
// the last failure and when the next try is; a lease whose revocation is done or not waiting shows
// nothing, and no raw error leaves the store.
func TestDynamicLeaseRevocationProgressNamesTriesCauseAndNextTry(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	tenantID := "d6700001-0000-0000-0000-000000000001"
	seedTenant(t, s, tenantID)
	const epoch = "d6700001-0000-0000-0000-0000000000e1"
	next := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	seed := func(lease, status string, delivered bool, attempts int, lastError string) {
		t.Helper()
		pool := s.SystemPool()
		var outboxID int64
		if err := pool.QueryRow(ctx, `
			INSERT INTO outbox (tenant_id, destination, effect_lane, payload, idempotency_key, status, attempts, last_error, next_attempt_at, delivered_at)
			VALUES ($1, 'dynsecret.revoke', 'dynsecret.provider:pg', '{}'::bytea, $2, 'pending', $3, $4, $5::timestamptz, CASE WHEN $6::boolean THEN $5::timestamptz ELSE NULL END)
			RETURNING id`, tenantID, "revoke:"+lease, attempts, lastError, next, delivered).Scan(&outboxID); err != nil {
			t.Fatalf("seed outbox: %v", err)
		}
		var issueOutboxID int64
		if err := pool.QueryRow(ctx, `
			INSERT INTO outbox (tenant_id, destination, effect_lane, payload, idempotency_key, status)
			VALUES ($1, 'dynsecret.issue', 'dynsecret.provider:pg', '{}'::bytea, $2, 'delivered')
			RETURNING id`, tenantID, "issue:"+lease).Scan(&issueOutboxID); err != nil {
			t.Fatalf("seed issue outbox: %v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO dynamic_secret_leases
			       (tenant_id, tenant_epoch, id, idempotency_key, request_binding, provider, role, backend_ref, sealed_credential, sealed_preparation,
			        state, issue_outbox_id, revocation_status, revoke_outbox_id, issued_at, expires_at, hard_expires_at, revoked_at, updated_at)
			VALUES ($1, $7, $2, $2, 'sha256:x', 'pg', 'reader', 'ref', ''::bytea, ''::bytea, 'revoked', $6, $3, $4, $5, $5, $5, $5, $5)`,
			tenantID, lease, status, outboxID, next, issueOutboxID, epoch); err != nil {
			t.Fatalf("seed lease: %v", err)
		}
	}
	seed("lease-waiting", "pending", false, 5, store.StaticRotationClassUnreachable)
	seed("lease-done", "completed", true, 1, "")

	got, err := s.DynamicLeaseRevocationProgressOf(ctx, tenantID, "lease-waiting")
	if err != nil || got.Attempts != 5 || got.LastCause != "target_unreachable" || got.NextAttemptAt == nil || !got.NextAttemptAt.Equal(next) {
		t.Fatalf("waiting revocation = %+v, %v", got, err)
	}
	if done, err := s.DynamicLeaseRevocationProgressOf(ctx, tenantID, "lease-done"); err != nil || done != (store.DynamicLeaseRevocationProgress{}) {
		t.Fatalf("a finished revocation shows progress: %+v, %v", done, err)
	}
	if none, err := s.DynamicLeaseRevocationProgressOf(ctx, tenantID, "no-such-lease"); err != nil || none.NextAttemptAt != nil {
		t.Fatalf("an unknown lease shows progress: %+v, %v", none, err)
	}
}

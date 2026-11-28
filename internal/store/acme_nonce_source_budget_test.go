// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestACMENonceSourceCleanupKeepsActiveAndOtherTenantBuckets(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenantID = "a1507000-0000-4000-8b01-000000000020"
	const otherTenant = "a1507000-0000-4000-8b02-000000000021"
	seedTenant(t, s, tenantID)
	seedTenant(t, s, otherTenant)
	const stale = "acme:nonce-source:stale"
	const active = "acme:nonce-source:active"
	for _, item := range []struct{ tenant, bucket string }{
		{tenantID, stale}, {tenantID, active}, {otherTenant, stale},
	} {
		if allowed, _, err := s.RateLimitTake(ctx, item.tenant, item.bucket, 1, 1); err != nil || !allowed {
			t.Fatalf("seed bucket %q: allowed=%v error=%v", item.bucket, allowed, err)
		}
	}
	for _, tenant := range []string{tenantID, otherTenant} {
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE rate_limits SET updated_at = now() - interval '1 hour'
				WHERE tenant_id = $1 AND bucket = $2`, tenant, stale)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(tenant string) int {
		t.Helper()
		var n int
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM rate_limits WHERE tenant_id = $1`, tenant).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if allowed, _, err := s.RateLimitTakeACMENonceSource(ctx, tenantID, "fresh", 1, time.Minute); err != nil || !allowed {
		t.Fatalf("fresh source budget: allowed=%v error=%v", allowed, err)
	}
	if got := count(otherTenant); got != 1 {
		t.Fatalf("other tenant bucket count after tenant cleanup = %d, want 1", got)
	}
	if allowed, _, err := s.RateLimitTakeACMENonceSource(ctx, tenantID, "fresh", 1, time.Minute); err != nil || allowed {
		t.Fatalf("repeated source budget: allowed=%v error=%v", allowed, err)
	}
	if allowed, _, err := s.RateLimitTakeACMENonceSource(ctx, otherTenant, "fresh", 1, time.Minute); err != nil || !allowed {
		t.Fatalf("other tenant source budget: allowed=%v error=%v", allowed, err)
	}
	if got := count(tenantID); got != 2 {
		t.Fatalf("active tenant bucket count = %d, want 2", got)
	}
	if got := count(otherTenant); got != 1 {
		t.Fatalf("other tenant bucket count after its own cleanup = %d, want 1", got)
	}
}

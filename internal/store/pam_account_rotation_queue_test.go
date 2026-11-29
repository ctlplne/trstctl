// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestPAMAccountRotationQueueFairnessAndRetrySchedule(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "rotation queue"}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	seed := func(tenant string, count int, base int) []string {
		t.Helper()
		ids := make([]string, 0, count)
		err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			for n := 0; n < count; n++ {
				id := fmt.Sprintf("17400000-0000-4000-8000-%012d", base+n)
				ended := now.Add(-time.Hour).Add(time.Duration(n) * time.Second)
				if err := s.ApplyPAMSessionStartedTx(ctx, tx, store.PAMSession{
					TenantID: tenant, ID: id, TargetType: "webconsole", TargetID: "console",
					Role: "account", Status: store.PAMSessionStatusExpired,
					Subject: "operator", RequestedBy: "operator", StartedAt: ended.Add(-time.Hour),
					ExpiresAt: ended, EndedAt: &ended, AccountRotationProvider: "provider",
				}); err != nil {
					return err
				}
				ids = append(ids, id)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	firstTenant := seed(tenantA, 101, 1)
	seed(tenantB, 1, 1000)
	batch, err := s.ListPAMSessionsAwaitingAccountRotation(ctx, now, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	perTenant := map[string]int{}
	for _, row := range batch {
		perTenant[row.TenantID]++
	}
	if perTenant[tenantA] != 5 || perTenant[tenantB] != 1 {
		t.Fatalf("rotation selection did not share the bounded batch: %v", perTenant)
	}
	if err := s.RecordPAMSessionAccountRotationRetry(ctx, tenantA, firstTenant[0], now); err != nil {
		t.Fatal(err)
	}
	batch, err = s.ListPAMSessionsAwaitingAccountRotation(ctx, now, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range batch {
		if row.ID == firstTenant[0] {
			t.Fatal("the scheduled retry stayed due immediately")
		}
	}
	if err := s.RecordPAMSessionAccountRotationRetry(ctx, tenantA, firstTenant[0], now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var attempts int
	var next time.Time
	if err := s.SystemPool().QueryRow(ctx, `SELECT attempts,next_attempt_at FROM pam_account_rotation_retries
		WHERE tenant_id=$1 AND session_id=$2`, tenantA, firstTenant[0]).Scan(&attempts, &next); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || !next.Equal(now.Add(4*time.Minute)) {
		t.Fatalf("rotation retry schedule: attempts=%d next=%s", attempts, next)
	}
	seen := map[string]bool{}
	cursor := ""
	for range 2 {
		one, err := s.ListPAMSessionsAwaitingAccountRotation(ctx, now, cursor, 1)
		if err != nil || len(one) != 1 {
			t.Fatalf("one tenant per turn: rows=%v error=%v", one, err)
		}
		seen[one[0].TenantID] = true
		cursor = one[0].TenantID
	}
	if !seen[tenantA] || !seen[tenantB] {
		t.Fatalf("rotation cursor did not visit both tenants: %v", seen)
	}
}

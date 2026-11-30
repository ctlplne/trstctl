// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPolicyVersionLockIsTenantScoped(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	entered := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- s.WithPolicyVersionLock(ctx, tenantA, func(context.Context) error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-firstDone:
		t.Fatalf("first tenant lock returned before callback: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	const waiters = 20
	var sameEntered atomic.Int32
	started := make(chan struct{}, waiters)
	sameDone := make(chan error, waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			started <- struct{}{}
			sameDone <- s.WithPolicyVersionLock(ctx, tenantA, func(context.Context) error {
				sameEntered.Add(1)
				return nil
			})
		}()
	}
	for i := 0; i < waiters; i++ {
		<-started
	}
	time.Sleep(150 * time.Millisecond)
	if got := sameEntered.Load(); got != 0 {
		t.Fatalf("%d same-tenant waiters entered before release", got)
	}
	otherEntered := make(chan struct{})
	otherDone := make(chan error, 1)
	go func() {
		otherDone <- s.WithPolicyVersionLock(ctx, tenantB, func(context.Context) error {
			close(otherEntered)
			return nil
		})
	}()
	select {
	case <-otherEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("another tenant waited on the policy version lock")
	}
	if err := <-otherDone; err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < waiters; i++ {
		if err := <-sameDone; err != nil {
			t.Fatal(err)
		}
	}
	if got := sameEntered.Load(); got != waiters {
		t.Fatalf("completed %d same-tenant commands, want %d", got, waiters)
	}
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM policy_version_tenant_locks WHERE tenant_id=$1`, tenantA).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			t.Fatalf("another tenant saw %d lock rows", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

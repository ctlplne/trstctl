// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A start whose proven outcome could not be recorded in line is settled by the
// bounded background retry, and a restore refuses until it is.
func TestRetryTokenSettleResolvesAnOutcomeThatWasNotRecorded(t *testing.T) {
	dsn := os.Getenv("TRSTCTL_STORE_TEST_DSN")
	if dsn == "" {
		t.Fatal("store TestMain did not configure the embedded PostgreSQL fixture")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	tenant, operation, eventID := uuid.NewString(), uuid.NewString(), "retry-settle-"+uuid.NewString()
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(),
			`DELETE FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant)
	})
	// A plain error is neither no-effect nor terminal: the start stays open.
	boom := errors.New("outcome not recorded")
	if err := s.withRestoreActivity(ctx, tenant, operation, "ingress", "event-append", eventID,
		func(context.Context) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("activity = %v; want the callback error", err)
	}
	started := func() bool {
		var n int
		if err := s.SystemPool().QueryRow(ctx, `SELECT count(*) FROM trstctl_recovery.restore_activity_tokens
			WHERE tenant_id=$1 AND operation_id=$2 AND phase='started'`, tenant, operation).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	if !started() {
		t.Fatal("start was not left open")
	}
	s.retryTokenSettle(tenant, operation, "ingress", "event-append", eventID)
	for deadline := time.Now().Add(10 * time.Second); started(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("background retry never settled the start")
		}
	}
}

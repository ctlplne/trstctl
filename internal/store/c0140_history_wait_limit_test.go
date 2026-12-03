// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// C0140: while one tenant's history rewrite holds the deployment-wide
// operation lock, a command that shares the lock and carries a request's wait
// limit gives up with the retryable busy error instead of waiting for the
// rewrite to end. Once the rewrite ends the same command runs.
func TestSharedHistoryWaiterGivesUpAtItsLimitC0140(t *testing.T) {
	primary := newStore(t)
	peer := openHistoryRewritePeer(t)
	const tenant = "c0140000-0000-4000-8000-000000000001"
	entered := make(chan struct{})
	release := make(chan struct{})
	rewrite := make(chan error, 1)
	go func() {
		rewrite <- store.NewHistoryRewriteCoordinator(primary).WithRewriteOperation(context.Background(), func(context.Context) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	started := time.Now()
	ran := false
	err := peer.WithPrivacyRecoveryBarrier(
		store.WithHistoryOperationWaitLimit(context.Background(), 150*time.Millisecond), tenant, "c0140 command",
		func(context.Context) error { ran = true; return nil })
	if !errors.Is(err, store.ErrPrivacyHistoryOperationActive) || ran {
		t.Fatalf("limited waiter: err=%v ran=%v, want the busy error and no run", err, ran)
	}
	if waited := time.Since(started); waited < 150*time.Millisecond || waited > 3*time.Second {
		t.Fatalf("limited waiter returned after %s", waited)
	}
	if got := peer.SystemPool().Stat().AcquiredConns(); got != 0 {
		t.Fatalf("the waiter kept %d connections", got)
	}

	close(release)
	if err := waitHistoryRewriteResult(t, rewrite); err != nil {
		t.Fatal(err)
	}
	if err := peer.WithPrivacyRecoveryBarrier(
		store.WithHistoryOperationWaitLimit(context.Background(), 5*time.Second), tenant, "c0140 command",
		func(context.Context) error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("after the rewrite: err=%v ran=%v", err, ran)
	}
}

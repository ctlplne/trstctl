// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// C0526: one recording's lock is held across the callback, so a second holder
// (another replica uses the same PostgreSQL lock) waits; another recording does not.
func TestC0526PAMRecordingLockSerializesHolders(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	var inside atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithPAMRecordingLock(ctx, tenantA, "sess-1", func(context.Context) error {
			inside.Add(1)
			close(entered)
			<-release
			inside.Add(-1)
			return nil
		})
	}()
	<-entered
	second := make(chan int32, 1)
	go func() {
		_ = s.WithPAMRecordingLock(ctx, tenantA, "sess-1", func(context.Context) error {
			second <- inside.Load()
			return nil
		})
	}()
	if err := s.WithPAMRecordingLock(ctx, tenantA, "sess-2", func(context.Context) error { return nil }); err != nil {
		t.Fatalf("another recording was blocked: %v", err)
	}
	select {
	case <-second:
		t.Fatal("second holder entered while the first held the lock")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := <-second; got != 0 {
		t.Fatalf("second holder saw %d holders inside", got)
	}
}

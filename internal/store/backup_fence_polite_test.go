// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// A backup that waits for one long write must not hold up every write behind it: other
// writers pass while it waits, and it still gets the fence when the long one ends.
func TestBackupWaitingForOneLongWriteDoesNotStopTheOthers(t *testing.T) {
	s := newStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	long, err := s.SystemPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = long.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := long.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", store.BackupWriteFenceAdvisoryLockKey); err != nil {
		t.Fatal(err)
	}
	fenced := make(chan error, 1)
	go func() {
		fenced <- s.WithBackupWriteFence(ctx, func(context.Context) error { return nil })
	}()
	time.Sleep(200 * time.Millisecond)

	// Over three seconds of waiting, each new writer gets its turn soon.
	for began := time.Now(); time.Since(began) < 3*time.Second; {
		asked := time.Now()
		other, err := s.SystemPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = other.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", store.BackupWriteFenceAdvisoryLockKey)
		_ = other.Rollback(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(asked); took > 1500*time.Millisecond {
			t.Fatalf("a writer waited %s behind a backup that waits for another writer", took)
		}
		time.Sleep(100 * time.Millisecond)
	}
	select {
	case err := <-fenced:
		t.Fatalf("the fence was taken beside a writer: %v", err)
	default:
	}
	if err := long.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-fenced; err != nil {
		t.Fatal(err)
	}
}

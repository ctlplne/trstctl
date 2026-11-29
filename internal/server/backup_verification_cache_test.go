// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
)

func TestBackupVerificationCacheRunsOnePassAndExpiresItsResult(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls atomic.Int32
	cache := newBackupVerificationCache(func() (backup.VerifyReport, error) {
		calls.Add(1)
		started <- struct{}{}
		<-release
		return backup.VerifyReport{Verified: true, CheckedAt: time.Now().UTC()}, nil
	})
	if report, err := cache.Verify(); err == nil || report.Verified {
		t.Fatalf("pending verification reported a ready backup: %+v %v", report, err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("verification pass did not start")
	}
	for range 20 {
		if report, err := cache.Verify(); err == nil || report.Verified {
			t.Fatalf("concurrent reader reported a ready backup: %+v %v", report, err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("verification passes = %d, want one", got)
	}
	release <- struct{}{}
	awaitBackupVerification(t, cache)
	if report, err := cache.Verify(); err != nil || !report.Verified {
		t.Fatalf("completed verification was not cached: %+v %v", report, err)
	}
	cache.mu.Lock()
	cache.finished = cache.finished.Add(-2 * cache.interval)
	cache.mu.Unlock()
	if report, err := cache.Verify(); err == nil || report.Verified {
		t.Fatalf("stale verification reported a ready backup: %+v %v", report, err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh pass did not start")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("verification passes = %d, want two", got)
	}
	release <- struct{}{}
	awaitBackupVerification(t, cache)
}

func awaitBackupVerification(t *testing.T, cache *backupVerificationCache) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cache.mu.Lock()
		running := cache.running
		cache.mu.Unlock()
		if !running {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("verification pass did not finish")
}

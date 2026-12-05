// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
)

// C0119: a read-only caller cannot turn the three backup-readiness reads into
// a re-hash per request. Many concurrent GETs of the DR posture, the
// operations dashboard and the upgrade preflight start one verification pass
// between them, answer without waiting for it, and keep serving its result
// until the interval passes.
func TestServedConcurrentBackupReadinessReadsShareOneVerificationC0119(t *testing.T) {
	var passes atomic.Int32
	release := make(chan struct{})
	cache := newBackupVerificationCache(func() (backup.VerifyReport, error) {
		passes.Add(1)
		<-release
		return backup.VerifyReport{Verified: true, CreatedAt: time.Now().UTC(), CheckedAt: time.Now().UTC(),
			Checks: []backup.ArtifactCheck{{Name: "event-log", Required: true, Verified: true}}}, nil
	})
	var clock sync.Mutex
	now := time.Now()
	cache.now = func() time.Time {
		clock.Lock()
		defer clock.Unlock()
		return now
	}
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, nil, func(d *Deps) {
		d.BackupDirectory = t.TempDir()
		d.BackupVerifier = cache.Verify
	})
	registerServedTenant(t, h, "Backup read load")
	token := seedScopedTokenSubject(t, h.store, h.tenant, "reader", "access:read")
	routes := []string{"/api/v1/platform/dr-posture", "/api/v1/operations/dashboard", "/api/v1/platform/upgrade-preflight"}

	burst := func() {
		t.Helper()
		var wg sync.WaitGroup
		codes := make(chan int, 60)
		for i := 0; i < 60; i++ {
			wg.Add(1)
			go func(route string) {
				defer wg.Done()
				status, _ := secretsReq(t, h, http.MethodGet, route, token, nil)
				codes <- status
			}(routes[i%len(routes)])
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			t.Fatal("readiness reads waited on the verification pass")
		}
		close(codes)
		for status := range codes {
			if status != http.StatusOK {
				t.Fatalf("readiness read = %d", status)
			}
		}
	}

	// While the first pass runs, every read answers at once and none starts
	// another pass.
	burst()
	if got := passes.Load(); got != 1 {
		t.Fatalf("verification passes during the first burst = %d, want 1", got)
	}
	close(release)
	deadline := time.Now().Add(10 * time.Second)
	for {
		cache.mu.Lock()
		finished := !cache.finished.IsZero() && !cache.running
		cache.mu.Unlock()
		if finished {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the verification pass did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The finished result is served from the cache.
	burst()
	if got := passes.Load(); got != 1 {
		t.Fatalf("verification passes after a cached result = %d, want 1", got)
	}
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/platform/dr-posture", token, nil)
	if status != http.StatusOK || len(body) == 0 {
		t.Fatalf("dr posture = %d %s", status, body)
	}
	// Once the interval passes, the next burst starts exactly one more pass.
	clock.Lock()
	now = now.Add(backupVerificationInterval + time.Second)
	clock.Unlock()
	burst()
	if got := passes.Load(); got != 2 {
		t.Fatalf("verification passes after the interval = %d, want 2", got)
	}
}

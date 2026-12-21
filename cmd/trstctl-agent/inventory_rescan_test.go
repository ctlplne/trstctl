// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func waitForScans(t *testing.T, scans *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for scans.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("scans = %d, want %d", scans.Load(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Finished host work asks for a rescan, a burst of requests shares one scan,
// and nothing runs before the start-up inventory has finished.
func TestCertificateRescanAfterHostWorkWaitsForStartupAndCoalesces(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var scans atomic.Int32
	startup := make(chan struct{})
	r := startCertificateRescanner(ctx, startup, 0, 20*time.Millisecond, 0, func(context.Context) error {
		scans.Add(1)
		return nil
	})
	r.Request()
	time.Sleep(60 * time.Millisecond)
	if got := scans.Load(); got != 0 {
		t.Fatalf("scanned %d times before the start-up inventory finished", got)
	}
	close(startup)
	waitForScans(t, &scans, 1)
	for i := 0; i < 5; i++ {
		r.Request()
	}
	waitForScans(t, &scans, 2)
	time.Sleep(80 * time.Millisecond)
	if got := scans.Load(); got != 2 {
		t.Fatalf("a burst of requests caused %d scans, want one more", got-1)
	}
}

// A request soon after a scan waits out the minimum gap, so a busy relay cannot
// keep the scanner running.
func TestCertificateRescanHonorsTheMinimumGap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var scans atomic.Int32
	startup := make(chan struct{})
	close(startup)
	const gap = 250 * time.Millisecond
	r := startCertificateRescanner(ctx, startup, 0, time.Millisecond, gap, func(context.Context) error {
		scans.Add(1)
		return nil
	})
	started := time.Now()
	r.Request()
	waitForScans(t, &scans, 1)
	if elapsed := time.Since(started); elapsed < gap-20*time.Millisecond {
		t.Fatalf("first requested scan after %s, want the minimum gap since start %s", elapsed, gap)
	}
	second := time.Now()
	r.Request()
	waitForScans(t, &scans, 2)
	if elapsed := time.Since(second); elapsed < gap-20*time.Millisecond {
		t.Fatalf("second requested scan after %s, want at least %s", elapsed, gap)
	}
}

// The periodic scan runs without any request, and a nil rescanner ignores
// requests.
func TestCertificateRescanRunsPeriodically(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var scans atomic.Int32
	startup := make(chan struct{})
	close(startup)
	startCertificateRescanner(ctx, startup, 30*time.Millisecond, time.Millisecond, 0, func(context.Context) error {
		scans.Add(1)
		return nil
	})
	waitForScans(t, &scans, 2)
	var none *certificateRescanner
	none.Request()
	if startCertificateRescanner(ctx, startup, time.Minute, time.Second, time.Minute, nil) != nil {
		t.Fatal("a rescanner with nothing to run was started")
	}
}

func TestInventoryRescanEveryValidation(t *testing.T) {
	for every, ok := range map[time.Duration]bool{0: true, time.Minute: true, 6 * time.Hour: true, 30 * time.Second: false, -time.Minute: false} {
		if err := validInventoryRescanEvery(every); (err == nil) != ok {
			t.Errorf("validInventoryRescanEvery(%s) = %v, want ok=%t", every, err, ok)
		}
	}
}

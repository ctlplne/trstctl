// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// N0244: no more than maxConcurrentRepositoryClones clones run at once, and a
// waiting clone gives up when its context ends.
func TestN0244RepositoryClonesAreBoundedPerProcess(t *testing.T) {
	const cloneURL = "https://git.example.test/team/repo.git"
	resolver := n0244Resolver{}
	var running, peak atomic.Int64
	release := make(chan struct{})
	run := func(ctx context.Context, dir string, cfg []string, args ...string) error {
		if len(args) == 0 || args[0] != "clone" {
			return nil
		}
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		running.Add(-1)
		return nil
	}
	var wg sync.WaitGroup
	for i := 0; i < maxConcurrentRepositoryClones+3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tgt, err := prepareRepositoryTargetWithGitEgress(context.Background(), RepositoryScanConfig{CloneURL: cloneURL}, nil, RepositoryCloneEgress{}, resolver, run)
			if err == nil {
				tgt.Cleanup()
			}
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for running.Load() < maxConcurrentRepositoryClones && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := running.Load(); got != maxConcurrentRepositoryClones {
		t.Fatalf("running clones = %d, want %d", got, maxConcurrentRepositoryClones)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := prepareRepositoryTargetWithGitEgress(ctx, RepositoryScanConfig{CloneURL: cloneURL}, nil, RepositoryCloneEgress{}, resolver, run); err == nil {
		t.Fatal("an extra clone ran past the cap")
	}
	close(release)
	wg.Wait()
	if peak.Load() > maxConcurrentRepositoryClones {
		t.Fatalf("peak clones = %d", peak.Load())
	}
}

type n0244Resolver struct{}

func (n0244Resolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
}

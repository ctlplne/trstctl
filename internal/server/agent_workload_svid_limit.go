// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"sync"
	"time"
)

// Per-agent SVID issuance rate (C0276): a host agent may fetch a burst of
// workload SVIDs, then one more per refill interval. A host's workloads
// re-fetch ahead of expiry, a few per second at most, so this leaves normal
// use alone while keeping one agent from filling the shared agent pool or the
// audit trail.
const (
	workloadSVIDBurst       = 600
	workloadSVIDRefillEvery = 50 * time.Millisecond
	workloadSVIDMaxAgents   = 16384
)

// workloadSVIDLimiter is a token bucket per agent. The zero value is ready.
type workloadSVIDLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	buckets map[string]*workloadSVIDBucket
}

type workloadSVIDBucket struct {
	tokens float64
	last   time.Time
}

func (l *workloadSVIDLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if l.buckets == nil {
		l.buckets = map[string]*workloadSVIDBucket{}
	}
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= workloadSVIDMaxAgents {
			// Buckets that have refilled completely carry no state.
			for k, v := range l.buckets {
				if now.Sub(v.last) >= workloadSVIDBurst*workloadSVIDRefillEvery {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= workloadSVIDMaxAgents {
				return false
			}
		}
		b = &workloadSVIDBucket{tokens: workloadSVIDBurst, last: now}
		l.buckets[key] = b
	}
	b.tokens += float64(now.Sub(b.last)) / float64(workloadSVIDRefillEvery)
	if b.tokens > workloadSVIDBurst {
		b.tokens = workloadSVIDBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"sync"
	"time"
)

const (
	// kubernetesDecoyReaderWindow is how long a recorded reader of a decoy is
	// not recorded again (C0324).
	kubernetesDecoyReaderWindow = 5 * time.Minute
	// kubernetesDecoyReaderMax bounds the remembered readers per process.
	kubernetesDecoyReaderMax = 10000
)

// recentDecoyReaders remembers which (tenant, decoy, reader) triples were just
// recorded, so repeated audit batches from one reader append one event per
// window instead of one per batch. It is bounded; when full, unseen readers are
// recorded rather than dropped, so detection is never lost.
type recentDecoyReaders struct {
	mu   sync.Mutex
	seen map[[3]string]time.Time
}

// recent reports whether the reader was recorded within the window.
func (r *recentDecoyReaders) recent(now time.Time, tenant, decoy, reader string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	at, ok := r.seen[[3]string{tenant, decoy, reader}]
	return ok && now.Sub(at) < kubernetesDecoyReaderWindow
}

// mark remembers a recorded reader.
func (r *recentDecoyReaders) mark(now time.Time, tenant, decoy, reader string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[[3]string]time.Time{}
	}
	if len(r.seen) >= kubernetesDecoyReaderMax {
		for k, at := range r.seen {
			if now.Sub(at) >= kubernetesDecoyReaderWindow {
				delete(r.seen, k)
			}
		}
		if len(r.seen) >= kubernetesDecoyReaderMax {
			return
		}
	}
	r.seen[[3]string{tenant, decoy, reader}] = now
}

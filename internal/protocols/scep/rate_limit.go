// SPDX-License-Identifier: BUSL-1.1

package scep

import (
	"sync"
	"time"
)

type deviceWindowCounter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
	now  func() time.Time
}

func newDeviceWindowCounter(now func() time.Time) *deviceWindowCounter {
	if now == nil {
		now = time.Now
	}
	return &deviceWindowCounter{hits: make(map[string][]time.Time), now: now}
}

func (w *deviceWindowCounter) Allow(key string, max int, window time.Duration) bool {
	if w == nil || max <= 0 || key == "" {
		return true
	}
	if window <= 0 {
		window = 24 * time.Hour
	}
	now := w.now()
	cutoff := now.Add(-window)

	w.mu.Lock()
	defer w.mu.Unlock()
	prior := w.hits[key]
	kept := prior[:0]
	for _, ts := range prior {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= max {
		w.hits[key] = kept
		return false
	}
	w.hits[key] = append(kept, now)
	return true
}

// Message-failure limit (C0153, C0156): a PKIOperation whose CMS does not
// verify, decrypt or carry a valid request costs an RSA private-key operation
// and is the only signal a padding-oracle probe gets. One source is allowed a
// small number of such failures per window; after that its requests are
// refused before any key operation until the window passes.
const (
	messageFailureLimit   = 20
	messageFailureWindow  = time.Minute
	messageFailureSources = 16384
)

type failureCount struct {
	start time.Time
	n     int
}

type failureWindow struct {
	mu      sync.Mutex
	now     func() time.Time
	sources map[string]*failureCount
}

func newFailureWindow(now func() time.Time) *failureWindow {
	if now == nil {
		now = time.Now
	}
	return &failureWindow{now: now, sources: make(map[string]*failureCount)}
}

// blocked reports whether the source has used up its failures for the window.
func (f *failureWindow) blocked(source string) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.live(source)
	return c != nil && c.n >= messageFailureLimit
}

// record counts one failed message for the source.
func (f *failureWindow) record(source string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.live(source); c != nil {
		c.n++
		return
	}
	if len(f.sources) >= messageFailureSources {
		now := f.now()
		for key, c := range f.sources {
			if now.Sub(c.start) >= messageFailureWindow {
				delete(f.sources, key)
			}
		}
		// Still full: every tracked source failed within the window. New
		// sources share one bucket instead of growing the table.
		if len(f.sources) >= messageFailureSources {
			source = ""
			if c := f.live(source); c != nil {
				c.n++
				return
			}
		}
	}
	f.sources[source] = &failureCount{start: f.now(), n: 1}
}

func (f *failureWindow) live(source string) *failureCount {
	c := f.sources[source]
	if c == nil {
		return nil
	}
	if f.now().Sub(c.start) >= messageFailureWindow {
		delete(f.sources, source)
		return nil
	}
	return c
}

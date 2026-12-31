// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"time"
)

type sharedTailBatchKey struct{}

// WithSharedTailBatch opts one shared projection admission into a bounded
// series of single-message fetches. Exclusive and ordinary reads do not opt in.
func WithSharedTailBatch(ctx context.Context, shared bool) context.Context {
	return context.WithValue(ctx, sharedTailBatchKey{}, shared)
}

// The original fetch budget was 250 ms. The first fetch keeps that
// allowance. Extra fetches start only within the first 100 ms and get the
// balance of that smaller window. Slow apply and confirmed ACK retain their
// own deadlines. Never hold a grant until a backlog has drained.
type tailWindow struct {
	left     int
	deadline time.Time
}

func newTailWindow(shared bool) tailWindow {
	if shared {
		return tailWindow{left: 8}
	}
	return tailWindow{left: 1}
}

func (w *tailWindow) next(now time.Time) time.Duration {
	if w.left == 0 {
		return 0
	}
	w.left--
	if w.deadline.IsZero() {
		w.deadline = now.Add(100 * time.Millisecond)
		return 250 * time.Millisecond
	}
	if remaining := w.deadline.Sub(now); remaining >= time.Millisecond {
		return remaining
	}
	return 0
}

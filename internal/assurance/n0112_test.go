// SPDX-License-Identifier: BUSL-1.1

package assurance

import (
	"context"
	"errors"
	"testing"
	"time"
)

// N0112: concurrent Recent builds are bounded; a waiter honors its context.
func TestN0112RecentBuildsAreBounded(t *testing.T) {
	a := &Assembler{}
	a.recentOnce.Do(func() { a.recentSem = make(chan struct{}, recentConcurrency) })
	for i := 0; i < recentConcurrency; i++ {
		a.recentSem <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := a.Recent(ctx, "t1", time.Now().Add(-time.Hour), time.Now()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Recent with all slots busy = %v", err)
	}
}

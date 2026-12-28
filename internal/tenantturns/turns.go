// SPDX-License-Identifier: BUSL-1.1

// Package tenantturns shares a worker's round among organizations, so that the slow or
// endless work of one of them holds up no other.
package tenantturns

import (
	"context"
	"sync"
	"time"
)

// Run does the queued work of each organization, atOnce pieces at a time. The organizations
// take turns, one piece of an organization runs at a time, and an organization whose pieces
// have taken budget in this round waits for the next round with the rest. A zero budget sets
// no limit.
func Run[T any](ctx context.Context, organizations []string, queued map[string][]T, atOnce int, budget time.Duration, do func(ctx context.Context, organization string, piece T)) {
	var mu sync.Mutex
	var turns []string
	for _, organization := range organizations {
		if len(queued[organization]) > 0 {
			turns = append(turns, organization)
		}
	}
	spent := map[string]time.Duration{}
	changed := sync.NewCond(&mu)
	running := 0
	var group sync.WaitGroup
	for range max(1, atOnce) {
		group.Add(1)
		go func() {
			defer group.Done()
			mu.Lock()
			defer mu.Unlock()
			for ctx.Err() == nil {
				if len(turns) == 0 {
					if running == 0 {
						return
					}
					changed.Wait()
					continue
				}
				organization := turns[0]
				turns = turns[1:]
				piece := queued[organization][0]
				queued[organization] = queued[organization][1:]
				running++
				mu.Unlock()
				started := time.Now()
				do(ctx, organization, piece)
				mu.Lock()
				running--
				spent[organization] += time.Since(started)
				if len(queued[organization]) > 0 && (budget <= 0 || spent[organization] < budget) {
					turns = append(turns, organization)
				}
				changed.Broadcast()
			}
			changed.Broadcast()
		}()
	}
	group.Wait()
}

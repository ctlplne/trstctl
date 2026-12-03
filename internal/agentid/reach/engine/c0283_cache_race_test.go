// SPDX-License-Identifier: BUSL-1.1

package engine_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/agentid/reach/engine"
)

// TestC0283ConcurrentResolveDistinctTenants drives one Engine from several goroutines
// for distinct tenants, as the residual outbox sweeps do. Without the cache lock the
// unsynchronized map write is a race (and can be a fatal concurrent map write).
func TestC0283ConcurrentResolveDistinctTenants(t *testing.T) {
	src := newStaticGraphSource()
	const n = 32
	tenants := make([]string, n)
	for i := range tenants {
		tenants[i] = fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
		src.set(tenants[i], fixtureGraph(), "wm-1")
	}
	eng := engine.NewEngine(src)
	var wg sync.WaitGroup
	for _, id := range tenants {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, _, err := eng.Resolve(context.Background(), engine.AuthorityRequest{TenantID: id, ResourceValues: []string{"svc-payments"}}); err != nil {
					t.Errorf("Resolve: %v", err)
					return
				}
			}
		}(id)
	}
	wg.Wait()
}

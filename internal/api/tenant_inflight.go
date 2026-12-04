// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"sync"
	"time"
)

// Bounds on one fleet-reissuance run read (C0332).
const (
	fleetHydrationDeadline    = 15 * time.Second
	fleetHydrationPerTenantAt = 2
)

// tenantInflight caps how many calls of one expensive read a tenant has running
// at once, so one tenant cannot hold every shared API worker. The zero value is
// ready to use.
type tenantInflight struct {
	mu sync.Mutex
	n  map[string]int
}

// acquire takes a slot for tenantID; release returns it. ok is false when the
// tenant already holds fleetHydrationPerTenantAt slots.
func (t *tenantInflight) acquire(tenantID string) (release func(), ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n == nil {
		t.n = map[string]int{}
	}
	if t.n[tenantID] >= fleetHydrationPerTenantAt {
		return func() {}, false
	}
	t.n[tenantID]++
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.n[tenantID]--; t.n[tenantID] <= 0 {
				delete(t.n, tenantID)
			}
		})
	}, true
}

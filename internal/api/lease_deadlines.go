// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"sync"
	"time"
)

// leaseDeadlines keeps at most one wake per tenant. A wake is a hint, never
// authorization to revoke. The worker reads active leases from PostgreSQL
// and learns the next deadline there after each sweep, including at startup.
type leaseDeadlines struct {
	mu       sync.Mutex
	due      map[string]time.Time
	earliest time.Time
	changed  chan struct{}
}

func newLeaseDeadlines() *leaseDeadlines {
	return &leaseDeadlines{due: make(map[string]time.Time), changed: make(chan struct{}, 1)}
}

// ScheduleDynamicLeaseExpiry wakes the worker when a durable issue advances
// its next deadline. Only the tenant and time cross the dispatcher boundary.
func (a *API) ScheduleDynamicLeaseExpiry(tenant string, at time.Time) {
	if a.secrets != nil {
		a.secrets.deadlines.offer(tenant, at)
	}
}

func (d *leaseDeadlines) offer(tenant string, at time.Time) {
	if d == nil || tenant == "" || at.IsZero() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if old, ok := d.due[tenant]; ok && !at.Before(old) {
		return
	}
	d.due[tenant] = at
	if d.earliest.IsZero() || at.Before(d.earliest) {
		d.earliest = at
		select {
		case d.changed <- struct{}{}:
		default:
		}
	}
}

func (d *leaseDeadlines) next() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.earliest
}

func (d *leaseDeadlines) ready(now time.Time) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var tenants []string
	d.earliest = time.Time{}
	for tenant, at := range d.due {
		if !at.After(now) {
			tenants = append(tenants, tenant)
			delete(d.due, tenant)
			continue
		}
		if d.earliest.IsZero() || at.Before(d.earliest) {
			d.earliest = at
		}
	}
	return tenants
}

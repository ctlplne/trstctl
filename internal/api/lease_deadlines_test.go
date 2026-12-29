// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"sync"
	"testing"
	"time"
)

func TestLeaseDeadlinesCoalesceEarlierWakesPerTenant(t *testing.T) {
	d := newLeaseDeadlines()
	a := &API{secrets: &secretsService{deadlines: d}}
	start := time.Now()
	a.ScheduleDynamicLeaseExpiry("", start)
	a.ScheduleDynamicLeaseExpiry("empty", time.Time{})
	if !d.next().IsZero() || len(d.changed) != 0 {
		t.Fatal("empty hint scheduled a deadline")
	}
	var wg sync.WaitGroup
	for i := 1; i <= 100; i++ {
		wg.Go(func() {
			a.ScheduleDynamicLeaseExpiry("one", start.Add(time.Duration(i)*time.Second))
			a.ScheduleDynamicLeaseExpiry("two", start.Add(time.Duration(i+1)*time.Second))
		})
	}
	wg.Wait()
	if len(d.changed) != 1 || len(d.due) != 2 || !d.next().Equal(start.Add(time.Second)) {
		t.Fatal("missed or duplicated a wake")
	}
	<-d.changed
	if earlier := d.ready(start); len(earlier) != 0 {
		t.Fatal("woke too early")
	}
	if ready := d.ready(start.Add(time.Second)); len(ready) != 1 || ready[0] != "one" {
		t.Fatal("wrong tenant")
	}
	if !d.next().Equal(start.Add(2 * time.Second)) {
		t.Fatal("lost second deadline")
	}
	a.ScheduleDynamicLeaseExpiry("two", start)
	if len(d.changed) != 1 {
		t.Fatal("earlier issue did not wake worker")
	}
	if ready := d.ready(start); len(ready) != 1 || ready[0] != "two" || !d.next().IsZero() {
		t.Fatal("stale deadline remained")
	}
}

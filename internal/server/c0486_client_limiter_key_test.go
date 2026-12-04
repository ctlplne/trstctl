// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"fmt"
	"testing"
	"time"
)

// C0486: addresses inside one IPv6 /64 share a bucket.
func TestC0486IPv6Slash64SharesOneBucket(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	l := newClientRateLimiter(3, 100)
	for i := range 3 {
		if _, ok := l.allow(clientLimiterKey(fmt.Sprintf("2001:db8:1:2::%x", i+1)), now); !ok {
			t.Fatalf("request %d refused", i)
		}
	}
	if _, ok := l.allow(clientLimiterKey("2001:db8:1:2:ffff::9"), now); ok {
		t.Fatal("another address in the same /64 got a fresh bucket")
	}
	if _, ok := l.allow(clientLimiterKey("2001:db8:1:3::1"), now); !ok {
		t.Fatal("a different /64 was refused")
	}
	if l.size() != 2 {
		t.Fatalf("table size %d, want 2", l.size())
	}
	if clientLimiterKey("198.51.100.7") != "198.51.100.7" {
		t.Fatal("IPv4 key changed")
	}
}

// The full-table sweep runs at most once a second.
func TestC0486SweepIsThrottled(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	l := newClientRateLimiter(60, 1)
	l.allow("a", now)
	l.allow("b", now) // table full: sweeps (nothing refilled), overflow
	last := l.lastSweep
	l.allow("c", now.Add(100*time.Millisecond))
	if !l.lastSweep.Equal(last) {
		t.Fatal("swept again within a second")
	}
}

// C0486: the route-wide bucket bounds the total admitted rate however many
// client addresses call.
func TestC0486EndpointBucketBoundsManyClients(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	per := newClientRateLimiter(3, 2000)
	endpoint := newClientRateLimiter(3*tokenExchangeEndpointFactor, 1)
	admitted := 0
	for i := range 1000 {
		if _, ok := per.allow(fmt.Sprintf("client-%d", i), now); !ok {
			continue
		}
		if _, ok := endpoint.allow("endpoint", now); ok {
			admitted++
		}
	}
	if admitted != 3*tokenExchangeEndpointFactor {
		t.Fatalf("admitted %d requests, want the endpoint bucket's %d", admitted, 3*tokenExchangeEndpointFactor)
	}
}

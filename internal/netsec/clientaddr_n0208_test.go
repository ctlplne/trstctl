// SPDX-License-Identifier: BUSL-1.1

package netsec

import (
	"net/http/httptest"
	"testing"
)

// TestN0208ClientLimiterKeyAggregatesIPv6Prefix pins that a limiter key for an
// IPv6 client is its /64 while IPv4 stays exact.
func TestN0208ClientLimiterKeyAggregatesIPv6Prefix(t *testing.T) {
	a := httptest.NewRequest("GET", "/", nil)
	a.RemoteAddr = "[2001:db8:1:2::1]:443"
	b := httptest.NewRequest("GET", "/", nil)
	b.RemoteAddr = "[2001:db8:1:2:ffff::9]:443"
	if ClientLimiterKey(a) != ClientLimiterKey(b) {
		t.Fatalf("same /64 produced different keys: %q vs %q", ClientLimiterKey(a), ClientLimiterKey(b))
	}
	c := httptest.NewRequest("GET", "/", nil)
	c.RemoteAddr = "[2001:db8:1:3::1]:443"
	if ClientLimiterKey(a) == ClientLimiterKey(c) {
		t.Fatal("different /64 shared a key")
	}
	d := httptest.NewRequest("GET", "/", nil)
	d.RemoteAddr = "192.0.2.7:1234"
	if got := ClientLimiterKey(d); got != "192.0.2.7" {
		t.Fatalf("ipv4 key = %q", got)
	}
}

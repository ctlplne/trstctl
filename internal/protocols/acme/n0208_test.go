// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/netsec"
)

// N0208: the per-source key is the shared limiter key, so every /128 in one
// routed IPv6 /64 shares one budget.
func TestN0208SourceKeyIsTheSharedLimiterKey(t *testing.T) {
	a := httptest.NewRequest("GET", "/", nil)
	a.RemoteAddr = "[2001:db8:1:2::1]:443"
	b := httptest.NewRequest("GET", "/", nil)
	b.RemoteAddr = "[2001:db8:1:2:ffff::9]:443"
	if sourceKey(a) != sourceKey(b) {
		t.Fatalf("two addresses in one /64 got different keys: %q %q", sourceKey(a), sourceKey(b))
	}
	if sourceKey(a) != netsec.ClientLimiterKey(a) {
		t.Fatal("sourceKey diverged from netsec.ClientLimiterKey")
	}
}

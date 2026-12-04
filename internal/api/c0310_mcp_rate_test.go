// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// C0310: two tenants' same-named principals each get their own MCP budget.
func TestC0310MCPRateLimiterIsPerTenant(t *testing.T) {
	s := newAISurface(AISurfaceBackend{RateMax: 1})
	const tool = "graph"
	if !s.rateFor("tenant-a").Allow("tenant-a|bootstrap-admin|" + tool) {
		t.Fatal("first call refused")
	}
	if s.rateFor("tenant-a").Allow("tenant-a|bootstrap-admin|" + tool) {
		t.Fatal("tenant A's own budget was not enforced")
	}
	if !s.rateFor("tenant-b").Allow("tenant-b|bootstrap-admin|" + tool) {
		t.Fatal("tenant B's same-named principal was throttled by tenant A's calls")
	}
	first, second := s.rateFor("tenant-a"), s.rateFor("tenant-a")
	if first != second {
		t.Fatal("a tenant must keep one limiter across calls")
	}
}

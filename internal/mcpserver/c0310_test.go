// SPDX-License-Identifier: BUSL-1.1

package mcpserver

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/rca"
)

// C0310: same-named callers in different tenants do not share one budget.
func TestC0310RateLimitKeyIncludesTenant(t *testing.T) {
	rate := NewRateLimiter(1, time.Minute)
	rec := &auditsink.Recorder{}
	mk := func(tenant string) *Server {
		q := stubQuery{byTenant: map[string][]rca.Record{tenant: {{Source: "audit", ID: "e1", Summary: "x"}}}}
		return New(tenant, rca.NewPipeline(q, rec), rca.NewSynthesizer(aimodel.New(nil, nil)), rate, rec, "spiffe://example.org/mcp-server")
	}
	a, b := mk("t1"), mk("t2")
	tool := a.Tools()[0]
	if _, err := a.Call(context.Background(), "bootstrap-admin", "t1", tool, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Call(context.Background(), "bootstrap-admin", "t2", tool, "x"); err != nil {
		t.Fatalf("tenant t2 was throttled by tenant t1's budget: %v", err)
	}
}

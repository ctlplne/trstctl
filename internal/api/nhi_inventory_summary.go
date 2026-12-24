// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"sync"
	"time"
)

const (
	// A count that is faster than this is made anew for every request.
	slowNHICount = 500 * time.Millisecond
	// A slow count is reused for ten times as long as it took, so that counting takes at most a
	// tenth of one processor, and never for longer than this.
	maxNHISummaryAge = time.Minute
)

// nhiSummaries keeps the last totals of each tenant with a large inventory. The Home page asks for
// them every half minute in every open browser, and counting a hundred thousand records takes
// seconds. The answer says in generated_at when it was counted. A request for rows is never
// answered from here.
type nhiSummaries struct {
	mu       sync.Mutex
	byTenant map[string]*nhiSummary
}

type nhiSummary struct {
	mu     sync.Mutex // one count at a time for a tenant
	until  time.Time
	answer nhiInventoryResponse
}

func (s *nhiSummaries) of(tenantID string) *nhiSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byTenant == nil {
		s.byTenant = map[string]*nhiSummary{}
	}
	summary := s.byTenant[tenantID]
	if summary == nil {
		summary = &nhiSummary{}
		s.byTenant[tenantID] = summary
	}
	return summary
}

func (s *nhiSummaries) get(ctx context.Context, tenantID string, count func(context.Context, string) (nhiInventoryResponse, error)) (nhiInventoryResponse, error) {
	summary := s.of(tenantID)
	summary.mu.Lock()
	defer summary.mu.Unlock()
	if time.Now().Before(summary.until) {
		return summary.answer, nil
	}
	started := time.Now()
	answer, err := count(ctx, tenantID)
	if err != nil {
		return answer, err
	}
	answer.Items = []nhiInventoryItem{}
	summary.until = time.Time{}
	if took := time.Since(started); took > slowNHICount {
		summary.answer, summary.until = answer, time.Now().Add(min(10*took, maxNHISummaryAge))
	}
	return answer, nil
}

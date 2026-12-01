// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
)

const historyReadDeadline = 90 * time.Second

type historyReadSlots struct {
	mu     sync.Mutex
	active map[string]int
	limit  int
}

func newHistoryReadSlots(limit int) *historyReadSlots {
	return &historyReadSlots{active: make(map[string]int), limit: max(1, limit)}
}

func (s *historyReadSlots) acquire(tenantID string) (func(), bool) {
	s.mu.Lock()
	if s.active[tenantID] >= s.limit {
		s.mu.Unlock()
		return nil, false
	}
	s.active[tenantID]++
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.active[tenantID]--
		if s.active[tenantID] == 0 {
			delete(s.active, tenantID)
		}
		s.mu.Unlock()
	}, true
}

func historyReadRoute(method, path string) bool {
	if method != http.MethodGet {
		return false
	}
	if path == "/api/v1/audit/events" || path == "/api/v1/audit/export" ||
		strings.HasPrefix(path, "/api/v1/reports/evidence/") {
		return true
	}
	return strings.HasPrefix(path, "/api/v1/mdm/") && strings.Contains(path, "/devices/") && strings.HasSuffix(path, "/trace")
}

func (a *API) admitHistoryRead(w http.ResponseWriter, r *http.Request, tenantID string) (context.Context, func(), bool) {
	if !historyReadRoute(r.Method, r.URL.Path) {
		return r.Context(), func() {}, true
	}
	if a.historyReadSlots == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "history reads are unavailable"))
		return nil, nil, false
	}
	release, ok := a.historyReadSlots.acquire(tenantID)
	if !ok {
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusTooManyRequests, "too many in-flight history reads for this tenant"))
		return nil, nil, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), historyReadDeadline)
	return ctx, func() { cancel(); release() }, true
}

// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/bulkhead"
)

// B-1: AN-7 gives every subsystem its own bounded pool, and AN-6 puts every
// external effect through the outbox — but neither was readable from the
// served API, so an operator could not answer "is a queue backing up, and
// which one" without shell access to the metrics endpoint. This exposes the
// same in-process snapshots the pools and the outbox already keep.
//
// The pool stats are process-wide operational telemetry, not tenant rows:
// they carry subsystem names and counters, never credential or tenant data.
// The outbox view IS tenant-scoped, and stays so.

type bulkheadPoolStats struct {
	Name      string `json:"name"`
	Workers   int    `json:"workers"`
	Capacity  int    `json:"capacity"`
	Queued    int    `json:"queued"`
	Submitted int64  `json:"submitted"`
	Completed int64  `json:"completed"`
	Rejected  int64  `json:"rejected"`
	Panicked  int64  `json:"panicked"`
	// Saturation is queued/capacity as a percentage, so a caller can sort by
	// pressure without recomputing it. 0 when the pool is unbounded.
	Saturation int `json:"saturation_percent"`
}

type bulkheadStatsResponse struct {
	Served bool                `json:"served"`
	Pools  []bulkheadPoolStats `json:"pools"`
}

func toBulkheadPoolStats(stats bulkhead.Stats) bulkheadPoolStats {
	saturation := 0
	if stats.Capacity > 0 {
		saturation = stats.Queued * 100 / stats.Capacity
	}
	return bulkheadPoolStats{
		Name: stats.Name, Workers: stats.Workers, Capacity: stats.Capacity, Queued: stats.Queued,
		Submitted: stats.Submitted, Completed: stats.Completed, Rejected: stats.Rejected,
		Panicked: stats.Panicked, Saturation: saturation,
	}
}

// bulkheadExactCountersAllowed (C0340): the counters are process-wide, not
// tenant data, so exact values go only to a caller holding the dedicated
// operations:platform.read permission (admin holds it through the wildcard);
// every other tenant principal sees coarse pressure.
func bulkheadExactCountersAllowed(r *http.Request) bool {
	p, ok := r.Context().Value(principalCtxKey).(authz.Principal)
	return ok && p.Can(authz.OperationsPlatformRead, authz.Scope{TenantID: p.TenantID})
}

// coarseBulkheadPoolStats leaves a pool's name, size and a banded saturation
// (0 ok, 50 pressured, 100 saturated) and drops every cumulative counter.
func coarseBulkheadPoolStats(p bulkheadPoolStats) bulkheadPoolStats {
	band := 0
	switch {
	case p.Saturation >= 90:
		band = 100
	case p.Saturation >= 50:
		band = 50
	}
	return bulkheadPoolStats{Name: p.Name, Workers: p.Workers, Capacity: p.Capacity, Saturation: band}
}

// listBulkheadStats reports every bounded worker pool's live pressure. When no
// pool set is wired (a server assembled without the bulkheaded surfaces) it
// answers served=false with an empty list rather than 404 — the question "is
// anything saturated" has a truthful answer either way.
func (a *API) listBulkheadStats(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.tenant(r); !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.bulkheadStats == nil {
		a.writeJSON(w, http.StatusOK, bulkheadStatsResponse{Served: false, Pools: []bulkheadPoolStats{}})
		return
	}
	pools := []bulkheadPoolStats{}
	exact := bulkheadExactCountersAllowed(r)
	for _, stats := range a.bulkheadStats() {
		pool := toBulkheadPoolStats(stats)
		if !exact {
			pool = coarseBulkheadPoolStats(pool)
		}
		pools = append(pools, pool)
	}
	a.writeJSON(w, http.StatusOK, bulkheadStatsResponse{Served: true, Pools: pools})
}

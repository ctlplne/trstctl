// SPDX-License-Identifier: BUSL-1.1

package observ

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"sync"
	"time"
)

// Check is a named readiness probe for one dependency (DB, NATS, signer, …).
type Check struct {
	Name  string
	Probe func(ctx context.Context) error
}

// Readiness aggregates dependency probes into a /readyz endpoint. Each actual
// evaluation runs child spans; public requests briefly share one result.
type Readiness struct {
	tracer *Tracer
	checks []Check

	publicMu       sync.Mutex
	publicPending  chan struct{}
	publicResult   *publicReadinessResult
	publicValidTil time.Time
	// since is when each check took the state it has, as this process saw it.
	since map[string]CheckState
}

type publicReadinessResult struct {
	ready    bool
	checks   map[string]string
	degraded []string
	public   map[string]any
	states   []CheckState
}

// The states of a check. Only StateFailed takes a server out of rotation.
const (
	StateOK       = "ok"
	StateDegraded = "degraded"
	StateFailed   = "failed"
)

// CheckState is one check of the public answer with the detail that only signed-in
// readers may see.
type CheckState struct {
	Name, State, Detail string
	Since               time.Time
}

// Report is the answer that GET /readyz gives now, check by check in check order:
// both read one shared evaluation, so they cannot disagree. public are the counts
// that the public answer carries beside the checks. available is false when ctx
// ended while somebody else's evaluation was still running.
func (r *Readiness) Report(ctx context.Context) (ready bool, states []CheckState, public map[string]any, available bool) {
	result, available := r.publicEvaluation(ctx)
	return result.ready, result.states, result.public, available
}

const publicReadinessCacheTTL = time.Second
const publicReadinessProbeBudget = 10 * time.Second

// NewReadiness builds a readiness aggregator over the given checks.
func NewReadiness(tracer *Tracer, checks ...Check) *Readiness {
	if tracer == nil {
		tracer = NewTracer(nil)
	}
	return &Readiness{tracer: tracer, checks: checks}
}

// DegradedError is a probe outcome between ok and failed: the dependency is
// reachable but the probe was shed by load (a saturated request pool, an
// exhausted probe budget). Readiness stays 200 so a load balancer keeps the
// replica in rotation. The public check and degraded list show which probe was
// shed; authenticated diagnostics retain its reason.
type DegradedError struct {
	Reason string
	// Public names counts that the public readiness answer carries beside the check.
	Public map[string]any
}

func (e DegradedError) Error() string { return "degraded: " + e.Reason }

// Degraded builds the shed-by-load probe outcome.
func Degraded(reason string) error { return DegradedError{Reason: reason} }

// Evaluate runs every probe and returns whether all passed plus a per-dependency
// result ("ok", "degraded: …" or the error text). A degraded probe does not fail
// readiness. Each probe runs under a child span of ctx.
func (r *Readiness) Evaluate(ctx context.Context) (bool, map[string]string) {
	ok, results, _ := r.EvaluateDetailed(ctx)
	return ok, results
}

// EvaluateDetailed is Evaluate plus the names of the probes that answered
// degraded, in check order.
func (r *Readiness) EvaluateDetailed(ctx context.Context) (bool, map[string]string, []string) {
	ok, results, degraded, _ := r.evaluate(ctx)
	return ok, results, degraded
}

func (r *Readiness) evaluate(ctx context.Context) (bool, map[string]string, []string, map[string]any) {
	public := map[string]any{}
	allOK := true
	results := make(map[string]string, len(r.checks))
	var degraded []string
	for _, c := range r.checks {
		cctx, span := r.tracer.Start(ctx, "readiness."+c.Name)
		err := c.Probe(cctx)
		var shed DegradedError
		switch {
		case err == nil:
			results[c.Name] = "ok"
			span.SetAttr("status", "ok")
		case errors.As(err, &shed):
			results[c.Name] = shed.Error()
			degraded = append(degraded, c.Name)
			maps.Copy(public, shed.Public)
			span.SetAttr("status", "degraded")
		default:
			allOK = false
			results[c.Name] = err.Error()
			span.SetAttr("status", "error")
		}
		span.End()
	}
	return allOK, results, degraded, public
}

// publicEvaluation bounds probe work across concurrent public requests. The
// signed-in views read the same result through Report, with the probe detail.
func (r *Readiness) publicEvaluation(requestCtx context.Context) (publicReadinessResult, bool) {
	for {
		r.publicMu.Lock()
		if r.publicResult != nil && time.Now().Before(r.publicValidTil) {
			result := *r.publicResult
			r.publicMu.Unlock()
			return result, true
		}
		if pending := r.publicPending; pending != nil {
			r.publicMu.Unlock()
			select {
			case <-pending:
				continue
			case <-requestCtx.Done():
				return publicReadinessResult{}, false
			}
		}
		pending := make(chan struct{})
		r.publicPending = pending
		r.publicMu.Unlock()
		return r.runPublicEvaluation(requestCtx, pending), true
	}
}

func (r *Readiness) runPublicEvaluation(requestCtx context.Context, pending chan struct{}) publicReadinessResult {
	defer func() {
		r.publicMu.Lock()
		r.publicPending = nil
		close(pending)
		r.publicMu.Unlock()
	}()
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(requestCtx), publicReadinessProbeBudget)
	defer cancel()
	ready, detailed, degraded, public := r.evaluate(probeCtx)
	degradedNames := make(map[string]bool, len(degraded))
	for _, name := range degraded {
		degradedNames[name] = true
	}
	checks := make(map[string]string, len(detailed))
	states := make([]CheckState, 0, len(r.checks))
	for _, check := range r.checks {
		state := CheckState{Name: check.Name, State: StateFailed, Detail: detailed[check.Name]}
		switch {
		case state.Detail == "ok":
			state.State, state.Detail = StateOK, ""
		case degradedNames[check.Name]:
			state.State = StateDegraded
		}
		checks[check.Name] = state.State
		states = append(states, state)
	}
	result := publicReadinessResult{ready: ready, checks: checks, degraded: degraded, public: public, states: states}
	r.publicMu.Lock()
	r.stampSince(states, time.Now().UTC())
	r.publicResult = &result
	r.publicValidTil = time.Now().Add(publicReadinessCacheTTL)
	r.publicMu.Unlock()
	return result
}

// stampSince keeps each state's first sighting. The caller holds publicMu.
func (r *Readiness) stampSince(states []CheckState, now time.Time) {
	if r.since == nil {
		r.since = map[string]CheckState{}
	}
	for i := range states {
		seen, ok := r.since[states[i].Name]
		if !ok || seen.State != states[i].State {
			seen = CheckState{State: states[i].State, Since: now}
			r.since[states[i].Name] = seen
		}
		states[i].Since = seen.Since
	}
}

// Handler serves GET /readyz: 200 with per-dependency status when ready, 503 when
// any dependency is down. Public checks return only ok, degraded, or failed.
func (r *Readiness) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		result, available := r.publicEvaluation(req.Context())
		if !available {
			return
		}
		status := http.StatusOK
		overall := "ok"
		if !result.ready {
			status = http.StatusServiceUnavailable
			overall = "degraded"
		}
		body := map[string]any{"status": overall, "checks": result.checks}
		if len(result.degraded) > 0 {
			// Ready, but these probes were shed by load: 200 keeps the replica in
			// rotation while the list makes the shedding visible and alertable.
			body["degraded"] = result.degraded
		}
		maps.Copy(body, result.public)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
}

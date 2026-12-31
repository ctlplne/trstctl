// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"fmt"
	"math"
	"time"

	"trstctl.com/trstctl/internal/bulkhead"
)

// RuntimeBudget binds a live result to this stack and this path's measurement
// window. The peaks can occur at different instants. Head and Applied are
// the pair that produced the largest observed projection lag.
type RuntimeBudget struct {
	Run           string    `json:"run"`
	TenantID      string    `json:"tenant_id"`
	HotPath       string    `json:"hot_path"`
	Phase         string    `json:"phase"`
	Start         time.Time `json:"start"`
	End           time.Time `json:"end"`
	Readings      int       `json:"readings"`
	Pool          string    `json:"pool"`
	Submitted     int64     `json:"submitted"`
	QueueCapacity int       `json:"queue_capacity"`
	MaxQueued     int       `json:"max_queued"`
	Head          uint64    `json:"head"`
	Applied       uint64    `json:"applied"`
	Responses     int       `json:"responses"`
	Failed        int       `json:"failed"`
}

func livePool(path string) string {
	switch path {
	case "api.issuance", "api.inventory", "api.secrets":
		return bulkhead.SubsystemAPI
	case "api.graph_risk":
		return bulkhead.SubsystemQuery
	case "protocol.enrollment":
		return bulkhead.SubsystemProtocolHTTP
	case "revocation.ocsp_crl":
		return bulkhead.SubsystemRevocationHTTP
	case "signer.rpc":
		return bulkhead.SubsystemSigning
	case "spine.projection_replay":
		return bulkhead.SubsystemProjections
	default:
		return ""
	}
}

// Queue and checkpoint counters belong to the installation. Only the isolated
// eval stack with exactly our tenant can supply this workload's observations.
func (s *liveEvalStack) checkBudgetTenant(ctx context.Context) error {
	count, err := s.store.TenantCountUpToTwo(ctx)
	if err != nil || count != 1 {
		return fmt.Errorf("cannot establish single-tenant scope")
	}
	if tenant, err := s.store.GetTenant(ctx, liveTenantID); err != nil || tenant.TenantID != liveTenantID {
		return fmt.Errorf("missing live tenant")
	}
	if stopped, err := s.store.ProjectionTenantQuarantined(ctx, liveTenantID); err != nil || stopped {
		return fmt.Errorf("cannot establish live tenant projection health")
	}
	return nil
}

func (b *RuntimeBudget) record(stats bulkhead.Stats, head, applied uint64) error {
	if stats.Name != b.Pool || stats.Capacity != b.QueueCapacity || stats.Capacity <= 0 ||
		stats.Queued < 0 || stats.Queued > stats.Capacity {
		return fmt.Errorf("invalid queue observation for %s", b.Pool)
	}
	if head == 0 || applied > head || head-applied > math.MaxInt {
		return fmt.Errorf("invalid durable projection checkpoint")
	}
	if b.Readings == 0 || head-applied > b.Head-b.Applied {
		b.Head, b.Applied = head, applied
	}
	b.MaxQueued = max(b.MaxQueued, stats.Queued)
	b.Readings++
	return nil
}

func (b *RuntimeBudget) countHTTP(status int) {
	b.Responses++
	if status >= 500 && status < 600 {
		b.Failed++
	}
}

func (b *RuntimeBudget) directOperation(op operation) operation {
	return func() error {
		err := op()
		b.Responses++
		if err != nil {
			b.Failed++
		}
		return err
	}
}

func (b *RuntimeBudget) covers(result *Result, run string) bool {
	started, err := time.Parse(time.RFC3339Nano, run)
	return err == nil && b.Run == run && !b.Start.Before(started) && b.End.After(b.Start) &&
		b.TenantID == liveTenantID && b.Phase != "" && b.Phase == result.Phase &&
		b.HotPath == result.HotPath && b.Pool != "" && b.Pool == livePool(result.HotPath)
}

func (b *RuntimeBudget) apply(result *Result, slo HotPathSLO, run string) {
	expected := result.Samples + 1 // a warm-up failure also counts
	if slo.HotPath == "api.issuance" {
		expected *= 2 // create and transition
	}
	result.RuntimeBudget = b
	lag := b.Head - b.Applied
	if !b.covers(result, run) || b.Readings < 2 || b.Submitted < int64(expected) || b.Responses != expected ||
		b.QueueCapacity <= 0 || b.MaxQueued < 0 || b.MaxQueued > b.QueueCapacity || b.Head == 0 || b.Applied > b.Head || lag > math.MaxInt {
		result.Failures = append(result.Failures, "incomplete served budget observations")
		result.Met = false
		return
	}
	result.ErrorBudgetPercent = 100 * float64(b.Failed) / float64(b.Responses)
	result.QueueSaturation = float64(b.MaxQueued) / float64(b.QueueCapacity)
	result.ProjectionLagEvents = int(lag)
	result.checkBudgets(slo)
}

func (s *liveEvalStack) measureLive(ctx context.Context, pools *bulkhead.Set, run string, phase LoadPhase,
	slo HotPathSLO, op operation, injections map[string]Observation) (Result, error) {
	b := RuntimeBudget{Run: run, TenantID: liveTenantID, HotPath: slo.HotPath, Phase: phase.Name, Pool: livePool(slo.HotPath)}
	pool := pools.Pool(b.Pool)
	if pool == nil {
		return Result{}, fmt.Errorf("no serving pool for %s", b.HotPath)
	}
	if err := s.checkBudgetTenant(ctx); err != nil {
		return Result{}, err
	}
	b.Start = time.Now().UTC()
	before := pool.Stats()
	b.QueueCapacity = before.Capacity
	sample := func() error {
		read, cancel := context.WithTimeout(context.WithValue(ctx, liveObserverKey{}, true), time.Second)
		defer cancel()
		health, err := s.store.ProjectionTailHealth(read)
		if err != nil || health.FailedSequence != 0 {
			return fmt.Errorf("projection checkpoint unavailable or failed")
		}
		head, err := s.log.LastSequence(read)
		if err != nil {
			return fmt.Errorf("stream head unavailable")
		}
		return b.record(pool.Stats(), head, health.AppliedSequence)
	}
	if err := sample(); err != nil {
		return Result{}, err
	}
	if b.Pool == bulkhead.SubsystemProjections {
		// The replay driver calls Apply directly. Submit that same work to
		// the projection pool so its queue really admits these calls.
		apply := op
		op = func() error {
			done := make(chan error, 1)
			if err := pool.Submit(func() { done <- apply() }); err != nil {
				return err
			}
			select {
			case err := <-done:
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	if b.Pool == bulkhead.SubsystemProjections || b.Pool == bulkhead.SubsystemSigning {
		op = b.directOperation(op)
	}
	// Short paths still have both boundary readings. At most one additional
	// read is in flight, and there is no work left behind for the next path.
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				done <- nil
				return
			case <-tick.C:
				if err := sample(); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	s.budget = &b
	injected, supplied := injections[slo.HotPath]
	result := measure(slo, op, phase.Samples, injected)
	s.budget = nil
	close(stop)
	if err := <-done; err != nil {
		return Result{}, err
	}
	if err := sample(); err != nil {
		return Result{}, err
	}
	after := pool.Stats()
	b.End = time.Now().UTC()
	b.Submitted = after.Submitted - before.Submitted
	if err := s.checkBudgetTenant(ctx); err != nil {
		return Result{}, err
	}
	if supplied {
		result.Failures = append(result.Failures, "unscoped observations are fault injections only")
	}
	if before.Rejected != after.Rejected || before.Panicked != after.Panicked {
		result.Failures = append(result.Failures, "serving pool rejected work or recovered a panic")
	}
	result.Phase = phase.Name
	b.apply(&result, slo, run)
	return result, nil
}

// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const poolTestTenant = "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e"

func poolTestStore(t *testing.T) *store.Store {
	t.Helper()
	st := newStore(t)
	if err := st.UpsertTenant(context.Background(), store.Tenant{TenantID: poolTestTenant, Name: "idempotency-pool-test"}); err != nil {
		t.Fatalf("register tenant: %v", err)
	}
	return st
}

// DP2-050: a mutation's idempotency claim must not pin a pooled connection while
// the command runs, because the command opens its own transactions (emit ->
// WithTenant -> append + project). With the claim transaction held open, N
// concurrent mutations above half the pool deadlock on the pool until the
// acquire window expires and answer "datastore is busy" although the plane is
// idle; on the starting candidate eight parallel light writes took 10 s each and
// five of eight failed. The pool is 16 connections wide, so 16 concurrent
// requests whose callbacks each need one more connection reproduce it exactly.
func TestBoundMutationsDoNotHoldThePoolAcrossTheCallback(t *testing.T) {
	st := poolTestStore(t)
	idem := orchestrator.NewIdempotency(st)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	const requests = 16
	start := make(chan struct{})
	errs := make(chan error, requests)
	var wg sync.WaitGroup
	began := time.Now()
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := idem.DoBound(ctx, poolTestTenant, "pool-nesting-"+strconv.Itoa(i), "sha256:pool-nesting", func(ctx context.Context) ([]byte, error) {
				// The command's own transaction: what emit does for every event.
				err := st.WithTenant(ctx, poolTestTenant, func(tx pgx.Tx) error {
					_, execErr := tx.Exec(ctx, `SELECT pg_sleep(0.2)`)
					return execErr
				})
				if err != nil {
					return nil, err
				}
				return []byte(`{"ok":true}`), nil
			})
			errs <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	elapsed := time.Since(began)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent bound mutations must not starve each other on the pool: %v (after %s)", err, elapsed)
		}
	}
	if elapsed > 5*time.Second {
		t.Fatalf("16 concurrent 200 ms mutations took %s; the claim is still pinning the pool across the callback", elapsed)
	}
}

// AN-5 under a retry storm: identical in-flight requests (same key, same
// binding) execute the command once and every caller receives the canonical
// result, whether it arrived before or during the first execution.
func TestIdenticalInFlightBoundRequestsExecuteOnceAndReplay(t *testing.T) {
	st := poolTestStore(t)
	idem := orchestrator.NewIdempotency(st)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	const callers = 12
	var executions atomic.Int32
	start := make(chan struct{})
	results := make(chan string, callers)
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out, err := idem.DoBound(ctx, poolTestTenant, "retry-storm", "sha256:retry-storm", func(ctx context.Context) ([]byte, error) {
				n := executions.Add(1)
				time.Sleep(300 * time.Millisecond)
				return []byte(`{"execution":` + string(rune('0'+n)) + `}`), nil
			})
			errs <- err
			if err == nil {
				results <- string(out)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	close(results)
	for err := range errs {
		if err != nil && !errors.Is(err, orchestrator.ErrInProgress) {
			t.Fatalf("identical in-flight request: %v", err)
		}
	}
	if n := executions.Load(); n != 1 {
		t.Fatalf("command executed %d times for one key, want once", n)
	}
	seen := map[string]int{}
	for r := range results {
		seen[r]++
	}
	if len(seen) != 1 {
		t.Fatalf("callers received different results for one key: %v", seen)
	}
	if seen[`{"execution":1}`] < 2 {
		t.Fatalf("waiters did not replay the canonical result: %v", seen)
	}
}

// A claim left pending by an abandoned request (the process died, or its release
// failed under pool pressure) must not lock the key for good: once it is older
// than any live command can be, the next identical retry takes it over and
// executes, and later retries replay that result.
func TestStalePendingClaimIsTakenOverByTheNextRetry(t *testing.T) {
	st := poolTestStore(t)
	idem := orchestrator.NewIdempotency(st)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	if _, err := st.SystemPool().Exec(ctx,
		`INSERT INTO idempotency_keys (tenant_id, key, status, request_binding, created_at)
		 VALUES ($1, 'stale-claim', 'pending', 'sha256:stale', now() - interval '3 minutes')`, poolTestTenant); err != nil {
		t.Fatalf("seed stale claim: %v", err)
	}
	var executions atomic.Int32
	run := func() ([]byte, error) {
		return idem.DoBound(ctx, poolTestTenant, "stale-claim", "sha256:stale", func(context.Context) ([]byte, error) {
			executions.Add(1)
			return []byte(`{"taken":true}`), nil
		})
	}
	began := time.Now()
	out, err := run()
	if err != nil || string(out) != `{"taken":true}` {
		t.Fatalf("takeover of a stale claim: %v %s", err, out)
	}
	if time.Since(began) > 10*time.Second {
		t.Fatalf("takeover waited %s; a stale claim must be reclaimed without the in-progress wait", time.Since(began))
	}
	if out2, err := run(); err != nil || string(out2) != `{"taken":true}` {
		t.Fatalf("replay after takeover: %v %s", err, out2)
	}
	if n := executions.Load(); n != 1 {
		t.Fatalf("command executed %d times, want once (takeover) then replay", n)
	}
}

// Under a fence that every attempt of a command holds, an open claim is the claim of an
// attempt that ended with its process. The next one, of the leader that took over, does not
// wait until the claim is old. A key that the fence does not cover may belong to a command
// that still runs, whatever its age.
func TestAnAbandonedClaimUnderAFenceIsTakenOverAtOnce(t *testing.T) {
	st := poolTestStore(t)
	idem := orchestrator.NewIdempotency(st)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	if _, err := st.SystemPool().Exec(ctx,
		`INSERT INTO idempotency_keys (tenant_id, key, status, request_binding)
		 VALUES ($1, 'fenced', 'pending', ''), ($1, 'shared', 'pending', '')`, poolTestTenant); err != nil {
		t.Fatal(err)
	}
	fenced := orchestrator.WithExclusiveClaim(ctx, "fenced")
	run := func(ctx context.Context, key string) ([]byte, error) {
		return idem.Do(ctx, poolTestTenant, key, func(context.Context) ([]byte, error) { return []byte(`"done"`), nil })
	}
	began := time.Now()
	if out, err := run(fenced, "fenced"); err != nil || string(out) != `"done"` {
		t.Fatalf("the next attempt = %s %v", out, err)
	}
	if waited := time.Since(began); waited > 10*time.Second {
		t.Fatalf("the next attempt waited %s for one that had ended", waited)
	}
	short, stop := context.WithTimeout(fenced, 2*time.Second)
	defer stop()
	if out, err := run(short, "shared"); err == nil {
		t.Fatalf("a key outside the fence was taken over: %s", out)
	}
}

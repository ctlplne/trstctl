// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
)

// Two recorders over one database stand for two replicas. A second request with the key of a
// command that is still at work must not run the command beside it: it waits, and gets the
// first one's answer.
func TestDurableCommandRunsOnceForOverlappingRequests(t *testing.T) {
	s := newStore(t)
	replicas := []*orchestrator.Idempotency{orchestrator.NewIdempotency(s), orchestrator.NewIdempotency(s)}
	ctx := t.Context()
	var runs atomic.Int32
	run := func(context.Context) ([]byte, error) {
		runs.Add(1)
		time.Sleep(time.Second)
		return []byte("one answer"), nil
	}
	answers := make(chan string, 3)
	for n, delay := range []time.Duration{0, 50 * time.Millisecond, 500 * time.Millisecond} {
		go func() {
			time.Sleep(delay)
			out, err := replicas[n%2].DoDurableEffectBound(ctx, tenantA, "overlap", "command", run)
			if err != nil {
				answers <- err.Error()
				return
			}
			answers <- string(out)
		}()
	}
	for range 3 {
		if got := <-answers; got != "one answer" {
			t.Errorf("answer = %q", got)
		}
	}
	if runs.Load() != 1 {
		t.Fatalf("the command ran %d times", runs.Load())
	}
}

// A command that outlasts both the wait and one lease keeps its lease, and the request that
// waited reads that it is still in progress.
func TestDurableCommandThatIsStillRunningIsNotTakenOver(t *testing.T) {
	s := newStore(t)
	first, second := orchestrator.NewIdempotency(s), orchestrator.NewIdempotency(s)
	ctx := t.Context()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := first.DoDurableEffectBound(ctx, tenantA, "long", "command", func(context.Context) ([]byte, error) {
			close(entered)
			<-release
			return []byte("late answer"), nil
		})
		done <- err
	}()
	<-entered
	for range 2 {
		_, err := second.DoDurableEffectBound(ctx, tenantA, "long", "command", func(context.Context) ([]byte, error) {
			t.Error("a running command was run a second time")
			return nil, nil
		})
		if !errors.Is(err, orchestrator.ErrInProgress) {
			t.Errorf("answer while the first runs = %v", err)
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// An attempt that failed gives the command back at once. An attempt that died keeps its
// lease until it runs out; the next request then carries the command to its end, and knows
// that a part of it may be done.
func TestDurableCommandIsCarriedOnAfterAFailedOrDeadAttempt(t *testing.T) {
	s := newStore(t)
	idem := orchestrator.NewIdempotency(s)
	ctx := t.Context()
	broken := errors.New("broken")
	if _, err := idem.DoDurableEffectBound(ctx, tenantA, "retried", "command", func(run context.Context) ([]byte, error) {
		if orchestrator.ResumesCommand(run) {
			t.Error("the first attempt resumes nothing")
		}
		return nil, broken
	}); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id, key, status, request_binding, lease_holder, lease_expires_at)
			VALUES ($1, 'died', 'bound', 'command', gen_random_uuid(), clock_timestamp() + interval '2 seconds')`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"retried", "died"} {
		began := time.Now()
		out, err := idem.DoDurableEffectBound(ctx, tenantA, key, "command", func(run context.Context) ([]byte, error) {
			if !orchestrator.ResumesCommand(run) {
				t.Errorf("%s: a later attempt does not know that it resumes", key)
			}
			return []byte("finished"), nil
		})
		if err != nil || string(out) != "finished" {
			t.Fatalf("%s: %q %v", key, out, err)
		}
		if took := time.Since(began); key == "died" && took < time.Second || key == "retried" && took > time.Second {
			t.Errorf("%s: carried on after %s", key, took)
		}
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/store"
)

func TestRunShutdownSettlesLifetimeActivityBeforeClosingStore(t *testing.T) {
	if testing.Short() {
		t.Skip("requires verified PostgreSQL")
	}
	st := newServerTestStore(t)
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	operationID := uuid.NewString()
	done := make(chan error, 1)
	go func() {
		done <- st.WithRestoreActivityAfterDrain(runCtx, store.RestoreControlTenantID,
			operationID, "build", "server-lifetime", func(context.Context) error {
				cancelRun()
				srv := &Server{store: st}
				// What was not delivered before the cancellation waits for the next start.
				if err := srv.shutdownForRun(runCtx); err != nil && !errors.Is(err, context.Canceled) {
					return fmt.Errorf("shutdown after cancellation: %w", err)
				}
				probeCtx, cancelProbe := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancelProbe()
				if err := st.SystemPool().Ping(probeCtx); err != nil {
					return fmt.Errorf("store closed before lifetime activity settled: %w", err)
				}
				return nil
			})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not release the lifetime restore activity")
	}
	var phase string
	if err := st.SystemPool().QueryRow(context.Background(), `SELECT phase
		FROM trstctl_recovery.restore_activity_tokens
		WHERE tenant_id=$1 AND operation_id=$2 AND activity_kind='build' AND lane='server-lifetime'`,
		store.RestoreControlTenantID, operationID).Scan(&phase); err != nil {
		t.Fatal(err)
	}
	if phase != "terminal" {
		t.Fatalf("lifetime restore activity phase=%q, want terminal", phase)
	}
	st.Close()
	if err := st.SystemPool().Ping(context.Background()); err == nil {
		t.Fatal("store remained open after lifetime activity settled")
	}
}

// A worker can be cancelled during its very first SQL batch. PostgreSQL may
// close that connection. The server still needs its own original session to
// record that all workers and listeners have drained.
func TestDrainedServerSurvivesWorkerCancellationDuringAdmission(t *testing.T) {
	st := newServerTestStore(t, store.WithPoolSizes(store.PoolSizes{Restore: 2}))

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	run, shutdown := context.WithCancel(ctx)
	defer shutdown()
	lifetime, worker := uuid.NewString(), uuid.NewString()
	const tenant = store.RestoreControlTenantID
	err := st.WithRestoreActivityAfterDrain(run, tenant, lifetime, "build", "server-lifetime", func(work context.Context) error {
		blocker, err := st.SystemPool().Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = blocker.Rollback(ctx) }()
		// Hold the admission commit lock in this disposable database until
		// the worker is actually waiting, then reproduce SIGTERM.
		if _, err := blocker.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(0x726573746f726542)); err != nil {
			return err
		}
		done := make(chan error, 1)
		go func() {
			done <- st.WithRestoreActivity(work, tenant, worker, "worker", "drain-probe", func(context.Context) error {
				return errors.New("worker entered before admission")
			})
		}()
		for {
			var queued bool
			if err := blocker.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted
				AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&queued); err != nil {
				return err
			}
			if queued {
				break
			}
			select {
			case err := <-done:
				return fmt.Errorf("worker returned before waiting for admission: %v", err)
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
		shutdown()
		select {
		case err := <-done:
			if err == nil || !errors.Is(work.Err(), context.Canceled) {
				return fmt.Errorf("expected cancelled worker, got %v (context %v)", err, work.Err())
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if err != nil {
		t.Fatalf("drained service lost its lifetime session: %v", err)
	}
	var settled, started int
	if err := st.SystemPool().QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE operation_id=$2 AND phase='terminal' AND lane='server-lifetime'),
		count(*) FILTER (WHERE operation_id=$3)
		FROM trstctl_recovery.restore_activity_tokens WHERE tenant_id=$1`, tenant, lifetime, worker).Scan(&settled, &started); err != nil {
		t.Fatal(err)
	}
	if settled != 1 || started != 0 {
		t.Fatalf("settled server count = %d, worker records = %d, want 1 and 0", settled, started)
	}
}

func TestDrainedServerRejectsSingleRestoreConnection(t *testing.T) {
	st := newServerTestStore(t, store.WithPoolSizes(store.PoolSizes{Restore: 1}))
	called := false
	err := st.WithRestoreActivityAfterDrain(t.Context(), store.RestoreControlTenantID, uuid.NewString(),
		"build", "server-lifetime", func(context.Context) error {
			called = true
			return nil
		})
	if err == nil || called || !strings.Contains(err.Error(), "postgres.restore_conns") {
		t.Fatalf("one connection must be refused before startup, called=%t err=%v", called, err)
	}
}

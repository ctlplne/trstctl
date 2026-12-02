// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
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
				if err := srv.shutdownForRun(runCtx); !errors.Is(err, context.Canceled) {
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

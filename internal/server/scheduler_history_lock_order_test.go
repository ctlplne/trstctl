// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

type aud116HistoryLockProbe struct {
	base        events.HistoryRewriteCoordinator
	readAttempt chan struct{}
	readOnce    sync.Once
}

func (p *aud116HistoryLockProbe) WithRewriteOperation(
	ctx context.Context,
	fn func(context.Context) error,
) error {
	return p.base.WithRewriteOperation(ctx, fn)
}

func (p *aud116HistoryLockProbe) WithCutover(
	ctx context.Context,
	fn func(context.Context) error,
) error {
	return p.base.WithCutover(ctx, fn)
}

func (p *aud116HistoryLockProbe) WithRead(
	ctx context.Context,
	fn func(context.Context) error,
) error {
	p.readOnce.Do(func() { close(p.readAttempt) })
	return p.base.WithRead(ctx, fn)
}

func TestOrdinaryMutationCannotInvertBackupAndHistoryFencesAUD116(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	// Opening the store and the log is not part of the lock-order scenario, so it
	// has its own deadline; the scenario keeps its five seconds.
	setupCtx, cancelSetup := context.WithTimeout(context.Background(), time.Minute)
	defer cancelSetup()

	st := newServerTestStore(t)
	probe := &aud116HistoryLockProbe{
		base:        store.NewHistoryRewriteCoordinator(st),
		readAttempt: make(chan struct{}),
	}
	log, err := eventstest.OpenFixture(
		setupCtx,
		config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true},
		events.WithHistoryRewriteCoordinator(probe),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	backupShared := make(chan struct{})
	allowAppend := make(chan struct{})
	appendFinished := make(chan struct{})
	mutationDone := make(chan error, 1)
	go func() {
		// The production producer shape: a tenant transaction (shared backup
		// fence) whose context is bound to that transaction for the append.
		mutationDone <- st.WithTenantEvent(ctx, tenantID, func(eventCtx context.Context, _ pgx.Tx) error {
			close(backupShared)
			select {
			case <-allowAppend:
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			_, err := log.Append(eventCtx, events.Event{
				ID: "aud116-lock-order-mutation", Type: "owner.updated",
				TenantID: tenantID, Data: []byte(`{"name":"lock-order"}`),
			})
			close(appendFinished)
			return err
		})
	}()

	select {
	case <-backupShared:
	case <-ctx.Done():
		t.Fatalf("tenant mutation did not acquire the shared backup fence: %v", context.Cause(ctx))
	}

	cutoverDone := make(chan error, 1)
	go func() {
		cutoverDone <- probe.WithCutover(ctx, func(cutoverCtx context.Context) error {
			close(allowAppend)
			// Append takes history(S) while its transaction owns backup(S). Waiting
			// until that attempt makes the inverse history(X)->backup(X) edge below
			// deterministic. Before the correction the append waited for history(S)
			// on a second session, where PostgreSQL could not see the cycle. Now it
			// tries the lock on its own transaction and gives way, so the cutover
			// gets the backup fence.
			select {
			case <-probe.readAttempt:
			case <-appendFinished:
			case <-cutoverCtx.Done():
				return context.Cause(cutoverCtx)
			}
			return st.PrepareTenantDataCutover(
				cutoverCtx,
				events.TenantDataRewriteReport{TenantID: tenantID},
				func(context.Context) error { return nil },
			)
		})
	}()

	mutationErr := <-mutationDone
	cutoverErr := <-cutoverDone
	if mutationErr != nil && !errors.Is(mutationErr, store.ErrPrivacyHistoryOperationActive) || cutoverErr != nil {
		t.Fatalf(
			"backup(S)->history(S) / history(X)->backup(X) cycle: mutation=%v cutover=%v",
			mutationErr, cutoverErr,
		)
	}
}

// With no cutover in progress the same producer takes the shared history
// barrier on its own transaction and appends.
func TestTenantEventAppendTakesHistoryReadOnItsTransactionAUD116(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(
		ctx,
		config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true},
		events.WithHistoryRewriteCoordinator(store.NewHistoryRewriteCoordinator(st)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	err = st.WithTenantEvent(ctx, tenantID, func(eventCtx context.Context, tx pgx.Tx) error {
		if _, err := log.Append(eventCtx, events.Event{
			ID: "aud116-in-transaction-read", Type: "owner.updated",
			TenantID: tenantID, Data: []byte(`{"name":"in-transaction"}`),
		}); err != nil {
			return err
		}
		var held bool
		if err := tx.QueryRow(eventCtx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
			AND pid = pg_backend_pid() AND mode = 'ShareLock' AND granted
			AND ((classid::bigint << 32) | objid::bigint) = $1)`, store.HistoryRewriteBarrierAdvisoryLockKey).Scan(&held); err != nil {
			return err
		}
		if !held {
			t.Error("the append did not take the shared history barrier on the tenant transaction")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

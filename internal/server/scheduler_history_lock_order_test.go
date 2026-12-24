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

// A mutation takes backup(S) and then history(S); a history cutover takes history(X) and then
// backup(X). The mutation only tries the history lock, so neither can wait for the other in a
// circle, whichever comes first.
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

	// mutate is the production producer shape: a tenant transaction (shared backup
	// fence) whose context is bound to that transaction for the append.
	mutate := func(ctx context.Context, eventID string, opened func() error) error {
		return st.WithTenantEvent(ctx, tenantID, func(eventCtx context.Context, _ pgx.Tx) error {
			if err := opened(); err != nil {
				return err
			}
			_, err := log.Append(eventCtx, events.Event{
				ID: eventID, Type: "owner.updated", TenantID: tenantID, Data: []byte(`{"name":"lock-order"}`),
			})
			return err
		})
	}
	prepare := func(cutoverCtx context.Context) error {
		return st.PrepareTenantDataCutover(cutoverCtx, events.TenantDataRewriteReport{TenantID: tenantID},
			func(context.Context) error { return nil })
	}

	t.Run("the cutover comes first", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		mutationDone := make(chan error, 1)
		cutoverErr := probe.WithCutover(ctx, func(cutoverCtx context.Context) error {
			// The mutation finds the history barrier taken when it begins. It holds the
			// backup fence without it, and gives way when it appends.
			go func() { mutationDone <- mutate(ctx, "aud116-after-cutover", func() error { return nil }) }()
			select {
			case <-probe.readAttempt:
			case <-cutoverCtx.Done():
				return context.Cause(cutoverCtx)
			}
			return prepare(cutoverCtx)
		})
		mutationErr := <-mutationDone
		if mutationErr != nil && !errors.Is(mutationErr, store.ErrPrivacyHistoryOperationActive) || cutoverErr != nil {
			t.Fatalf("backup(S)->history(S) / history(X)->backup(X) cycle: mutation=%v cutover=%v", mutationErr, cutoverErr)
		}
	})

	t.Run("the mutation comes first", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cutoverDone := make(chan error, 1)
		mutationErr := mutate(ctx, "aud116-before-cutover", func() error {
			go func() { cutoverDone <- probe.WithCutover(ctx, prepare) }()
			select {
			case err := <-cutoverDone:
				t.Errorf("a cutover went through under an open mutation: %v", err)
				cutoverDone <- err
			case <-time.After(300 * time.Millisecond): // it waits for the mutation
			}
			return nil
		})
		if cutoverErr := <-cutoverDone; mutationErr != nil || cutoverErr != nil {
			t.Fatalf("the mutation and the cutover that waited for it: mutation=%v cutover=%v", mutationErr, cutoverErr)
		}
	})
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

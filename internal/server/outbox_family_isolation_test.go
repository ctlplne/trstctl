// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Slow the real PostgreSQL candidate queries one at a time. Each family can
// establish that its queue is empty, even when the next family is still in SQL.
type staggeredOutboxClaims struct {
	armed  atomic.Bool
	claims atomic.Int64
	lane   chan struct{}
}

func (s *staggeredOutboxClaims) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (*staggeredOutboxClaims) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A claim travels with the lease recovery before it and its commit.
func (s *staggeredOutboxClaims) TraceBatchStart(ctx context.Context, _ *pgx.Conn, batch pgx.TraceBatchStartData) context.Context {
	if !s.armed.Load() || !slices.ContainsFunc(batch.Batch.QueuedQueries, func(q *pgx.QueuedQuery) bool {
		return strings.Contains(q.SQL, "WITH candidate AS") && strings.Contains(q.SQL, "FROM outbox o")
	}) {
		return ctx
	}
	select {
	case s.lane <- struct{}{}:
		defer func() { <-s.lane }()
	case <-ctx.Done():
		return ctx
	}
	s.claims.Add(1)
	timer := time.NewTimer(40 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
	return ctx
}

func (*staggeredOutboxClaims) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}

func (*staggeredOutboxClaims) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

func TestOutboxDrainBacksOffOnlyRepeatedEmptyPolls(t *testing.T) {
	var worker outboxDrainWorker
	now := time.Unix(1, 0)
	const wake = 3
	if !worker.shouldScan(false, 0, wake, now) {
		t.Fatal("a fresh worker must sweep even when no delivery is active")
	}
	for i, delay := range []time.Duration{25, 50, 100, 200, 200} {
		generation := uint64(i + 1)
		worker.finish(0, nil, generation, wake, now)
		now = now.Add(delay * time.Millisecond)
		early := now.Add(-time.Nanosecond)
		if worker.shouldScan(true, generation+1, wake, early) {
			t.Fatalf("empty poll %d restarted on an unrelated completion before %dms", i, delay)
		}
		if !worker.shouldScan(true, generation+1, wake, now) {
			t.Fatalf("poll %d would strand a child while the parent waits", i)
		}
		if !worker.shouldScan(true, generation+1, wake+1, early) {
			t.Fatal("a committed wake must interrupt idle polling")
		}
		if !worker.shouldScan(false, generation+1, wake, early) {
			t.Fatal("the last delivery must invalidate the old quiet scan immediately")
		}
		if worker.shouldScan(false, generation, wake, now) {
			t.Fatal("a valid quiet scan must survive the polling deadline")
		}
	}
	worker.finish(1, nil, 9, wake, now)
	if !worker.shouldScan(true, 9, wake, now) {
		t.Fatal("a worker that delivered must immediately check for more work")
	}
	worker.finish(0, nil, 9, wake, now)
	if !worker.shouldScan(true, 9, wake, now.Add(25*time.Millisecond)) {
		t.Fatal("a successful delivery must reset the empty poll delay")
	}
}

func TestOutboxDrainFinishesWithStaggeredEmptyQueries(t *testing.T) {
	tracer := &staggeredOutboxClaims{lane: make(chan struct{}, 1)}
	st := newServerTestStore(t, store.WithQueryTracer(tracer))
	pools := bulkhead.NewSet(
		bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxNotifications, Workers: 1, Queue: 4},
	)
	t.Cleanup(pools.Close)
	srv := &Server{outbox: orchestrator.NewOutbox(st), bulk: pools}
	tracer.armed.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("empty drain after %d sequential PostgreSQL claim queries: %v", tracer.claims.Load(), err)
	}
	var want int64
	for _, family := range outboxDispatchFamilies {
		if family.eventKeyKind == 0 {
			want++
		}
	}
	if got := tracer.claims.Load(); got != want {
		t.Fatalf("empty claim queries = %d, want one for each of %d configured SQL families", got, want)
	}
}

// A live dispatcher may already own a newly queued row when Drain starts.
// An empty claim query cannot certify quiescence while that worker is still
// handling the row: the caller must observe its completion before returning.
func TestOutboxDrainWaitsForLiveDispatcherClaimCI(t *testing.T) {
	for _, familyPools := range []bool{false, true} {
		name := "legacy"
		if familyPools {
			name = "family-pools"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			st := newServerTestStore(t)
			log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			set := bulkhead.NewSet(bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 1, Queue: 4})
			if familyPools {
				set = bulkhead.NewSet(
					bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 1, Queue: 4},
					bulkhead.Config{Name: bulkhead.SubsystemOutboxNotifications, Workers: 1, Queue: 4},
				)
			}
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			handler := orchestrator.HandlerFunc(func(callCtx context.Context, _ orchestrator.Message) error {
				close(started)
				select {
				case <-release:
					return nil
				case <-callCtx.Done():
					return callCtx.Err()
				}
			})
			srv, err := Build(ctx, Deps{Store: st, Log: log, Bulkhead: set, OutboxHandler: handler})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				unblock()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutdownCtx)
				_ = log.Close()
			})
			const tenant = "11111111-1111-1111-1111-111111111111"
			if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "live-drain-claim"}); err != nil {
				t.Fatal(err)
			}
			if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
				_, err := srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: tenant,
					Destination: "notification.test", IdempotencyKey: "live-drain-claim", Payload: []byte(`{}`)})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			srv.dispatchOnce(ctx)
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("live dispatcher did not claim the row")
			}
			drainCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Drain(drainCtx) }()
			select {
			case err := <-done:
				t.Fatalf("Drain returned before live delivery completed: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			unblock()
			if err := <-done; err != nil {
				t.Fatalf("Drain after live delivery: %v", err)
			}
		})
	}
}

// TestOutboxConnectorSaturationDoesNotStarveOtherFamilies is the adversarial
// AN-7 proof against real PostgreSQL. Two connector calls occupy every connector
// worker. External-CA and notification rows for the SAME tenant must still
// finish, a third connector sweep must shed promptly, and PostgreSQL
// must grant an ACCESS EXCLUSIVE table lock while the calls are blocked. That
// last assertion proves the claim transaction committed before external I/O.
func TestOutboxConnectorSaturationDoesNotStarveOtherFamilies(t *testing.T) {
	if testing.Short() {
		t.Skip("starts embedded PostgreSQL and NATS")
	}
	ctx := context.Background()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}

	set := bulkhead.NewSet(
		bulkhead.Config{Name: bulkhead.SubsystemAPI, Workers: 2, Queue: 8},
		bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxPAMDiscovery, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxDiscovery, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxCloudMachine, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxExternalCA, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxExternalCAIssue, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxConnectors, Workers: 2, Queue: 0},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxSecrets, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxSecretSync, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxManagedKeys, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxTransparency, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxCodeSigning, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxNotifications, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxTenantSeal, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxFleet, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxAuditFeeds, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxCMDBExports, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxEventKeyPreparation, Workers: 1, Queue: 4},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxEventKeyDestruction, Workers: 1, Queue: 4},
	)

	connectorStarted := make(chan string, 2)
	delivered := make(chan string, 8)
	releaseConnectors := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseConnectors) }) }

	handler := orchestrator.HandlerFunc(func(callCtx context.Context, message orchestrator.Message) error {
		if strings.HasPrefix(message.Destination, "connector.") {
			connectorStarted <- message.Destination
			select {
			case <-releaseConnectors:
				return nil
			case <-callCtx.Done():
				return callCtx.Err()
			}
		}
		delivered <- message.Destination
		return nil
	})

	srv, err := Build(ctx, Deps{Store: st, Log: log, Bulkhead: set, OutboxHandler: handler})
	if err != nil {
		release()
		set.Close()
		_ = log.Close()
		t.Fatalf("build control plane: %v", err)
	}
	t.Cleanup(func() {
		release()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	})

	const tenantID = "11111111-1111-1111-1111-111111111111"
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenantID, Name: "outbox-family-isolation"}); err != nil {
		t.Fatalf("upsert tenant: %v", err)
	}
	entries := []orchestrator.Entry{
		{TenantID: tenantID, Destination: "connector.deploy", IdempotencyKey: "family-connector-deploy", Payload: []byte(`{}`)},
		{TenantID: tenantID, Destination: "connector.right_size", IdempotencyKey: "family-connector-right-size", Payload: []byte(`{}`)},
		{TenantID: tenantID, Destination: "external-ca.issue", IdempotencyKey: "family-external-ca", Payload: []byte(`{}`)},
		{TenantID: tenantID, Destination: "notification.test", IdempotencyKey: "family-notification", Payload: []byte(`{}`)},
	}
	connectorIDs := make([]int64, 0, 2)
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for _, entry := range entries {
			id, enqueueErr := srv.outbox.Enqueue(ctx, tx, entry)
			if enqueueErr != nil {
				return enqueueErr
			}
			if strings.HasPrefix(entry.Destination, "connector.") {
				connectorIDs = append(connectorIDs, id)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("enqueue family rows: %v", err)
	}

	// One dispatcher tick must fan out to both configured connector workers. The
	// old test called dispatchOnce every 10ms while waiting, which also submitted
	// empty sweeps to every OTHER family on every iteration. Under race/coverage
	// that test-generated database storm could delay the second connector claim
	// or keep unrelated pools non-quiescent, measuring the polling loop instead
	// of the production dispatcher (whose wake channel coalesces bursts).
	//
	// Requiring one tick is stronger: if worker-count fan-out or SKIP LOCKED claim
	// concurrency breaks, right_size never starts and this fails directly.
	srv.dispatchOnce(ctx)
	started := map[string]bool{}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for len(started) < 2 {
		select {
		case destination := <-connectorStarted:
			started[destination] = true
		case <-deadline.C:
			t.Fatalf("only connector calls %v started; want deploy and right_size occupying both workers", started)
		}
	}

	wantFast := map[string]bool{
		"external-ca.issue": false,
		"notification.test": false,
	}
	fastDeadline := time.NewTimer(2 * time.Second)
	defer fastDeadline.Stop()
	for remaining := len(wantFast); remaining > 0; {
		select {
		case destination := <-delivered:
			seen, expected := wantFast[destination]
			if !expected {
				t.Fatalf("unexpected non-connector delivery %q", destination)
			}
			if !seen {
				wantFast[destination] = true
				remaining--
			}
		case <-fastDeadline.C:
			t.Fatalf("connector saturation starved other families; delivery state = %#v", wantFast)
		}
	}

	connectorPool := set.Pool(bulkhead.SubsystemOutboxConnectors)
	beforeRejected := connectorPool.Stats().Rejected
	start := time.Now()
	srv.dispatchOnce(ctx)
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("saturated connector tick blocked for %v; want prompt bounded-queue rejection", elapsed)
	}
	if got := connectorPool.Stats().Rejected; got <= beforeRejected {
		t.Fatalf("connector pool rejected count = %d, want > %d after saturated tick", got, beforeRejected)
	}

	// Wait until every non-connector sweep has completed, leaving only the two
	// blocked connector handlers. ACCESS EXCLUSIVE conflicts with every outbox
	// claim/update transaction, so NOWAIT succeeding proves no SQL transaction is
	// held across either external call.
	waitForNonConnectorOutboxPools(t, set)
	lockCtx, cancel := context.WithTimeout(ctx, time.Second)
	tx, err := acquireOutboxExclusiveProbeLock(lockCtx, st)
	if err != nil {
		cancel()
		t.Fatalf("outbox transaction remained open during blocked external calls: %v", err)
	}
	cancel()
	verifyCtx, verifyCancel := context.WithTimeout(ctx, time.Second)
	defer verifyCancel()
	for _, id := range connectorIDs {
		var status string
		if err := tx.QueryRow(verifyCtx, `SELECT status FROM outbox WHERE id = $1`, id).Scan(&status); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("read connector row %d under lock: %v", id, err)
		}
		if status != "processing" {
			_ = tx.Rollback(context.Background())
			t.Fatalf("connector row %d status = %q, want processing while external call is blocked", id, status)
		}
	}
	if err := tx.Rollback(verifyCtx); err != nil {
		t.Fatalf("rollback no-open-transaction probe: %v", err)
	}

	release()
	for _, id := range connectorIDs {
		waitForOutboxStatus(t, srv.outbox, tenantID, id, "delivered")
	}
}

// acquireOutboxExclusiveProbeLock distinguishes a short, legitimate claim/finalize
// transaction from the AN-6 failure this oracle guards against. NOWAIT can collide
// with a dispatcher transaction for a few milliseconds even after the pools report
// quiescent. We retry only PostgreSQL lock_not_available within the caller's strict
// deadline. The connector handlers remain blocked throughout, so a transaction held
// across their external I/O can never clear and still fails this probe.
func acquireOutboxExclusiveProbeLock(ctx context.Context, st *store.Store) (resultTx pgx.Tx, resultErr error) {
	// The driver can reach its socket deadline before the context timer callback
	// runs. Preserve both the transport error and the caller's exhausted budget;
	// do not retry unrelated errors or extend this probe's strict deadline.
	defer func() {
		if resultErr == nil {
			return
		}
		cause := ctx.Err()
		if cause == nil {
			if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
				cause = context.DeadlineExceeded
			}
		}
		if cause != nil && !errors.Is(resultErr, cause) {
			resultErr = errors.Join(resultErr, cause)
		}
	}()
	for {
		tx, err := st.SystemPool().Begin(ctx)
		if err != nil {
			return nil, err
		}
		if _, err = tx.Exec(ctx, `LOCK TABLE outbox IN ACCESS EXCLUSIVE MODE NOWAIT`); err == nil {
			return tx, nil
		}
		_ = tx.Rollback(context.Background())
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			return nil, err
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("outbox exclusive lock unavailable before probe deadline: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

func TestOutboxExclusiveLockProbeRejectsLongTransaction(t *testing.T) {
	st := newServerTestStore(t)
	blocker, err := st.SystemPool().Begin(context.Background())
	if err != nil {
		t.Fatalf("begin planted long transaction: %v", err)
	}
	t.Cleanup(func() { _ = blocker.Rollback(context.Background()) })
	// Even a read holds ACCESS SHARE until this transaction ends. ACCESS EXCLUSIVE
	// must therefore remain unavailable for the entire probe deadline.
	if _, err := blocker.Exec(context.Background(), `SELECT count(*) FROM outbox`); err != nil {
		t.Fatalf("hold outbox read lock: %v", err)
	}

	probeCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	tx, err := acquireOutboxExclusiveProbeLock(probeCtx, st)
	if tx != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal("exclusive-lock probe succeeded while a planted transaction held the outbox table")
	}
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exclusive-lock probe error = %v, want deadline exceeded for planted long transaction", err)
	}
}

func waitForNonConnectorOutboxPools(t *testing.T, set *bulkhead.Set) {
	t.Helper()
	// The customer-visible isolation requirement is asserted above with its own
	// strict two-second deadline. This wait covers only the bookkeeping sweeps
	// submitted by dispatchOnce so the exclusive-lock probe starts from a known
	// quiet database. Race instrumentation and whole-repository CPU pressure can
	// delay those empty sweeps without delaying either real non-connector row.
	deadline := time.Now().Add(5 * time.Second)
	for {
		allDone := true
		pending := make([]bulkhead.Stats, 0, len(outboxDispatchFamilies)-1)
		for _, family := range outboxDispatchFamilies {
			if family.pool == bulkhead.SubsystemOutboxConnectors {
				continue
			}
			stats := set.Pool(family.pool).Stats()
			if stats.Completed != stats.Submitted || stats.Queued != 0 {
				allDone = false
				pending = append(pending, stats)
			}
		}
		if allDone {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("non-connector outbox sweeps did not quiesce; pending pool stats: %+v", pending)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForOutboxStatus(t *testing.T, outbox *orchestrator.Outbox, tenantID string, id int64, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		record, err := outbox.Get(context.Background(), tenantID, id)
		if err != nil {
			t.Fatalf("get outbox row %d: %v", id, err)
		}
		if record.Status == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("outbox row %d status = %q, want %q", id, record.Status, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOutboxDispatchFamiliesAreDisjointAndComplete(t *testing.T) {
	cases := map[string]string{
		"external-ca.issue":               bulkhead.SubsystemOutboxExternalCAIssue,
		"external-ca.other":               bulkhead.SubsystemOutboxExternalCA,
		"connector.deploy":                bulkhead.SubsystemOutboxConnectors,
		"connector.right_size":            bulkhead.SubsystemOutboxConnectors,
		"dynsecret.issue":                 bulkhead.SubsystemOutboxSecrets,
		"secret.sync.vault":               bulkhead.SubsystemOutboxSecretSync,
		"managedkey.command":              bulkhead.SubsystemOutboxManagedKeys,
		"transparency.rekor":              bulkhead.SubsystemOutboxTransparency,
		"codesign.command":                bulkhead.SubsystemOutboxCodeSigning,
		"notification.expiry":             bulkhead.SubsystemOutboxNotifications,
		"tenantseal.seal":                 bulkhead.SubsystemOutboxTenantSeal,
		"incident.fleet_reissuance.batch": bulkhead.SubsystemOutboxFleet,
		"audit.feed.splunk":               bulkhead.SubsystemOutboxAuditFeeds,
		"audit.feed.sentinel":             bulkhead.SubsystemOutboxAuditFeeds,
		"cmdb.certificate_export":         bulkhead.SubsystemOutboxCMDBExports,
		"eventprivacy.prepare":            bulkhead.SubsystemOutboxEventKeyPreparation,
		"eventprivacy.destroy":            bulkhead.SubsystemOutboxEventKeyDestruction,
		"eventprivacy.prepare.extra":      bulkhead.SubsystemOutbox,
		"eventprivacy.destroy.extra":      bulkhead.SubsystemOutbox,
		"revocation.publish":              bulkhead.SubsystemOutbox,
		"remediation.rotate.verify":       bulkhead.SubsystemOutbox,
		"agent.audit.retry":               bulkhead.SubsystemOutbox,
		"acme.dns01.present":              bulkhead.SubsystemOutbox,
		"third-party.destination":         bulkhead.SubsystemOutbox,
		"cloud.machine.change":            bulkhead.SubsystemOutboxCloudMachine,
		"pam.discovery.scan":              bulkhead.SubsystemOutboxPAMDiscovery,
		"discovery.run":                   bulkhead.SubsystemOutboxDiscovery,
	}
	for destination, wantPool := range cases {
		matches := make([]string, 0, 1)
		for _, family := range outboxDispatchFamilies {
			if family.scopeMatches(destination) {
				matches = append(matches, family.pool)
			}
		}
		if len(matches) != 1 || matches[0] != wantPool {
			t.Errorf("destination %q matched pools %v, want only %q", destination, matches, wantPool)
		}
	}
}

func TestOutboxDrainHonorsConfiguredFamilyWorkerLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("starts embedded PostgreSQL and NATS")
	}
	ctx := context.Background()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	set := bulkhead.NewSet(
		bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 2, Queue: 8},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxExternalCAIssue, Workers: 1, Queue: 8},
	)
	started := make(chan string, 3)
	release := make(chan struct{})
	handler := orchestrator.HandlerFunc(func(ctx context.Context, message orchestrator.Message) error {
		started <- message.EffectLane
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	srv, err := Build(ctx, Deps{Store: st, Log: log, Bulkhead: set, OutboxHandler: handler})
	if err != nil {
		close(release)
		set.Close()
		_ = log.Close()
		t.Fatalf("build control plane: %v", err)
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	})

	const tenantID = "11111111-1111-1111-1111-111111111111"
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenantID, Name: "drain-family-limit"}); err != nil {
		t.Fatalf("upsert tenant: %v", err)
	}
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for index, lane := range []string{"external-ca.issue:authority:a", "external-ca.issue:authority:b", "external-ca.issue:authority:c"} {
			if _, err := srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{
				TenantID: tenantID, Destination: "external-ca.issue", EffectLane: lane,
				IdempotencyKey: fmt.Sprintf("drain-limit-%d", index), Payload: []byte(`{}`),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("enqueue drain rows: %v", err)
	}

	drained := make(chan error, 1)
	go func() { drained <- srv.Drain(ctx) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("configured external-CA drain worker did not start")
	}
	select {
	case lane := <-started:
		t.Fatalf("configured one-worker external-CA drain started a concurrent second lane %q", lane)
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	if err := <-drained; err != nil {
		t.Fatalf("drain: %v", err)
	}
	if got := len(started); got != 2 {
		t.Fatalf("remaining sequential deliveries = %d, want 2", got)
	}
}

// TestOutboxDrainWaitsForCrossFamilyChildWork proves causal quiescence. The CA
// handler waits until the connector worker is inside its idle poll, then creates
// connector work before returning. The old two-tick scoreboard mistook that idle
// poll for final quiet and could return before the connector worker woke.
func TestOutboxDrainWaitsForCrossFamilyChildWork(t *testing.T) {
	if testing.Short() {
		t.Skip("starts embedded PostgreSQL and NATS")
	}
	ctx := context.Background()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	set := bulkhead.NewSet(
		bulkhead.Config{Name: bulkhead.SubsystemOutbox, Workers: 1, Queue: 8},
		bulkhead.Config{Name: bulkhead.SubsystemOutboxConnectors, Workers: 1, Queue: 8},
	)
	const tenantID = "11111111-1111-1111-1111-111111111111"
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenantID, Name: "drain-causal-quiescence"}); err != nil {
		t.Fatalf("upsert tenant: %v", err)
	}

	var (
		srv     *Server
		childID int64
	)
	delivered := make(chan string, 2)
	childReady := make(chan struct{})
	handler := orchestrator.HandlerFunc(func(callCtx context.Context, message orchestrator.Message) error {
		switch message.Destination {
		case "ca.issue":
			// Drain's idle workers poll every 25ms. Enqueue just after the
			// connector worker begins its second idle poll, reproducing the old
			// false-quiet window without changing production timing.
			timer := time.NewTimer(30 * time.Millisecond)
			select {
			case <-callCtx.Done():
				timer.Stop()
				return callCtx.Err()
			case <-timer.C:
			}
			if err := st.WithTenant(callCtx, tenantID, func(tx pgx.Tx) error {
				var enqueueErr error
				childID, enqueueErr = srv.outbox.Enqueue(callCtx, tx, orchestrator.Entry{
					TenantID: tenantID, Destination: "connector.deploy",
					IdempotencyKey: "drain-causal-child", Payload: []byte(`{}`),
				})
				return enqueueErr
			}); err != nil {
				return err
			}
			// An external CA parent can wait for the child it just queued.
			// The child's family must resume even before the parent returns.
			select {
			case <-childReady:
			case <-callCtx.Done():
				return callCtx.Err()
			}
		case "connector.deploy":
			close(childReady)
		}
		delivered <- message.Destination
		return nil
	})
	srv, err = Build(ctx, Deps{Store: st, Log: log, Bulkhead: set, OutboxHandler: handler})
	if err != nil {
		set.Close()
		_ = log.Close()
		t.Fatalf("build control plane: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	})

	var parentID int64
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var enqueueErr error
		parentID, enqueueErr = srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: "ca.issue",
			IdempotencyKey: "drain-causal-parent", Payload: []byte(`{}`),
		})
		return enqueueErr
	}); err != nil {
		t.Fatalf("enqueue parent row: %v", err)
	}
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("drain parent and child: %v", err)
	}
	if childID == 0 {
		t.Fatal("parent delivery did not enqueue its connector child")
	}
	for _, id := range []int64{parentID, childID} {
		record, err := srv.outbox.Get(ctx, tenantID, id)
		if err != nil || record.Status != "delivered" {
			t.Fatalf("outbox row %d after drain = status %q err=%v, want delivered", id, record.Status, err)
		}
	}
	seen := map[string]bool{}
	for range 2 {
		seen[<-delivered] = true
	}
	if !seen["ca.issue"] || !seen["connector.deploy"] {
		t.Fatalf("drain deliveries = %v, want parent and cross-family child", seen)
	}
}

func TestDispatchIssuanceOnceDeliversOneInternalCARow(t *testing.T) {
	if testing.Short() {
		t.Skip("starts embedded PostgreSQL and NATS")
	}
	ctx := context.Background()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	delivered := make(chan string, 3)
	handler := orchestrator.HandlerFunc(func(_ context.Context, message orchestrator.Message) error {
		delivered <- message.Destination
		return nil
	})
	srv, err := Build(ctx, Deps{Store: st, Log: log, OutboxHandler: handler})
	if err != nil {
		_ = log.Close()
		t.Fatalf("build control plane: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	})

	const tenantID = "11111111-1111-1111-1111-111111111111"
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenantID, Name: "issuance-only-drain"}); err != nil {
		t.Fatalf("upsert tenant: %v", err)
	}
	var caIDs []int64
	var notificationID int64
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for _, key := range []string{"issuance-once-ca-1", "issuance-once-ca-2"} {
			id, err := srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{
				TenantID: tenantID, Destination: "ca.issue", IdempotencyKey: key, Payload: []byte(`{}`),
			})
			if err != nil {
				return err
			}
			caIDs = append(caIDs, id)
		}
		notificationID, err = srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: "notification.test", IdempotencyKey: "issuance-once-notification", Payload: []byte(`{}`),
		})
		return err
	}); err != nil {
		t.Fatalf("enqueue scoped drain rows: %v", err)
	}
	attempted, err := srv.DispatchIssuanceOnce(ctx)
	if err != nil {
		t.Fatalf("dispatch issuance once: %v", err)
	}
	if !attempted {
		t.Fatal("dispatch issuance once reported no attempted row")
	}
	select {
	case got := <-delivered:
		if got != "ca.issue" {
			t.Fatalf("issuance drain delivered %q, want ca.issue", got)
		}
	default:
		t.Fatal("issuance drain delivered no internal CA row")
	}
	select {
	case got := <-delivered:
		t.Fatalf("issuance drain also delivered unrelated %q row", got)
	default:
	}
	statusCounts := map[string]int{}
	for _, id := range caIDs {
		record, err := srv.outbox.Get(ctx, tenantID, id)
		if err != nil {
			t.Fatalf("get CA issuance row %d: %v", id, err)
		}
		statusCounts[record.Status]++
	}
	if statusCounts["delivered"] != 1 || statusCounts["pending"] != 1 {
		t.Fatalf("CA issuance statuses = %v, want one delivered and one pending", statusCounts)
	}
	record, err := srv.outbox.Get(ctx, tenantID, notificationID)
	if err != nil {
		t.Fatalf("get unrelated notification row: %v", err)
	}
	if record.Status != "pending" {
		t.Fatalf("unrelated notification status = %q, want pending", record.Status)
	}
}

func (f outboxDispatchFamily) scopeMatches(destination string) bool {
	included := len(f.scope.IncludePrefixes) == 0 && len(f.scope.IncludeDestinations) == 0
	for _, prefix := range f.scope.IncludePrefixes {
		included = included || strings.HasPrefix(destination, prefix)
	}
	for _, exact := range f.scope.IncludeDestinations {
		included = included || destination == exact
	}
	if !included {
		return false
	}
	for _, exact := range f.scope.ExcludeDestinations {
		if destination == exact {
			return false
		}
	}
	for _, prefix := range f.scope.ExcludePrefixes {
		if strings.HasPrefix(destination, prefix) {
			return false
		}
	}
	return true
}

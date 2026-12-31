// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// LagSampler receives the current projection lag — the number of events the read
// model is behind the head of the log (SPINE-009). The control plane wires it to a
// metric gauge so operators can alert on a divergent/stuck projection.
type LagSampler func(lag float64)

// TailWorker is the tailing projection worker (SPINE-009): a durable consumer over
// the event stream that applies each new event to the read model and tracks how far
// behind the log head the projection is. It closes the gap the audit found — without
// it, an event from a non-orchestrator path was only projected on the next boot
// replay (silent lag), and there was no operator signal for divergence.
//
// The orchestrator still projects its own served writes inline (synchronously, in
// the same transaction as the outbox enqueue), so this worker is the at-least-once
// safety net and the lag signal, not the only writer; applying an already-projected
// event is an idempotent upsert.
type TailWorker struct {
	log       *events.Log
	proj      *Projector
	sampler   LagSampler
	applied   atomic.Uint64 // highest stream sequence known applied to the read model
	lagPeriod time.Duration
}

var errTailNeedsExclusiveKeyState = errors.New("projections: tail event requires exclusive key-state admission")

// NewTailWorker returns a tailing projection worker over log and proj. sampler may
// be nil (no lag metric). lagPeriod is how often lag is sampled (a non-positive
// value uses a sensible default).
func NewTailWorker(log *events.Log, proj *Projector, sampler LagSampler, lagPeriod time.Duration) *TailWorker {
	if lagPeriod <= 0 {
		lagPeriod = 5 * time.Second
	}
	return &TailWorker{log: log, proj: proj, sampler: sampler, lagPeriod: lagPeriod}
}

// Applied returns the highest stream sequence known applied to the read model. It
// backs the lag computation and is initialized from the persisted projection
// checkpoint, so a clean restart does not report historical events as lag.
func (w *TailWorker) Applied() uint64 { return w.applied.Load() }

// Lag returns the current projection lag: the stream head sequence minus the highest
// sequence this worker has applied (0 when caught up). It is exported so a test can
// assert the lag returns to zero after the worker drains, and the server can sample
// it into a metric (SPINE-009).
func (w *TailWorker) Lag(ctx context.Context) (uint64, error) {
	if err := w.syncAppliedCheckpoint(ctx); err != nil {
		return 0, err
	}
	last, err := w.log.LastSequence(ctx)
	if err != nil {
		return 0, err
	}
	applied := w.applied.Load()
	if last <= applied {
		return 0, nil
	}
	return last - applied, nil
}

// Run tails the event stream and applies every event to the read model through the
// durable consumer until ctx is canceled (SPINE-009). It also samples projection
// lag on a fixed cadence into the configured sampler. It is meant to run in its own
// goroutine; a tail error (e.g. a poison event leaving the cursor stuck) is returned
// so the caller can log it and the lag metric surfaces the stall.
func (w *TailWorker) Run(ctx context.Context) error {
	// The tail is a bounded system worker: it applies one event at a time on the
	// store's reserved pool so a tenant burst that saturates the request pool
	// (correctly shed with 503s) cannot starve it into "tail worker stopped;
	// retrying" and take the projection out of readiness (DP2-056).
	ctx = store.WithReservedPool(ctx)
	if err := w.syncAppliedCheckpoint(ctx); err != nil {
		return err
	}
	var secretAuthority *secretSyncLifecycleAuthority
	var dynamicSecretAuthority *dynamicSecretLifecycleAuthority
	quarantine := newTenantPoisonQuarantine(w.proj.store)
	err := w.proj.withErasedHistory(ctx, w.log, func(read context.Context) error {
		var inspectErr error
		secretAuthority, inspectErr = classifySecretSyncLifecycle(read, w.log, quarantine)
		if inspectErr != nil {
			return inspectErr
		}
		dynamicSecretAuthority, inspectErr = classifyDynamicSecretLifecycle(read, w.log, quarantine)
		return inspectErr
	})
	if err != nil {
		return w.persistEnvelopeDecodeFailure(ctx, err)
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	var sampler sync.WaitGroup
	sampler.Add(1)
	go func() {
		defer sampler.Done()
		w.retryHeldErasureLoop(runCtx)
	}()
	if w.sampler != nil {
		sampler.Add(1)
		go func() {
			defer sampler.Done()
			w.sampleLagLoop(runCtx)
		}()
	}
	// Run must not return while its sampler can still report lag from this
	// invocation. A caller may retry immediately with a new worker after an
	// apply error, so cancel and join before handing control back.
	defer func() {
		cancelRun()
		sampler.Wait()
	}()
	advance := func(ctx context.Context, e events.Event) error {
		return retryWhileBusy(ctx, func() error { return w.proj.AdvanceCheckpoint(ctx, e.Sequence) })
	}
	var batchEventStarted bool
	var batchEventPending bool
	var retryExclusive bool
	tailErr := w.log.TailFromAdmitted(runCtx, w.proj.store.ProjectionCheckpoint,
		func(batchCtx context.Context, read func(context.Context) error) error {
			batchEventStarted = false
			batchEventPending = false
			mode := store.KeyStateShared
			if retryExclusive {
				mode = store.KeyStateExclusive
			}
			// Never carry an exclusive retry grant into a second delivery,
			// even if another replica took the original key-state event.
			batchCtx = events.WithSharedTailBatch(batchCtx, mode == store.KeyStateShared)
			err := w.proj.store.WithRestoreActivity(batchCtx, store.RestoreControlTenantID, uuid.NewString(),
				"worker", "projection-tail-batch", func(restored context.Context) error {
					err := w.proj.store.WithGlobalKeyStateAdmission(restored, mode, read)
					if err != nil || restored.Err() != nil {
						if err == nil {
							err = context.Cause(restored)
						}
						if !batchEventStarted {
							// Consumer bookkeeping before the first event has no
							// projection effect to recover.
							return store.RestoreActivityNoEffect(err)
						}
						if !batchEventPending {
							// Every event callback finished its durable checkpoint.
							// A late ACK or cancellation can replay, but the read
							// model has a complete terminal outcome.
							return store.RestoreActivityTerminal(err)
						}
					}
					return err
				})
			if errors.Is(err, errTailNeedsExclusiveKeyState) {
				// The shared read saw a key-state event before applying it.
				// It NAKed without a projection or ACK and released history/A;
				// refetch that event under exclusive A on the next batch.
				retryExclusive = true
				return nil
			}
			if err == nil {
				retryExclusive = false
			}
			return err
		}, func(readCtx context.Context, e events.Event) error {
			if isKeyStateMutationEventType(e.Type) && !retryExclusive {
				return errTailNeedsExclusiveKeyState
			}
			activityTenant := e.TenantID
			if _, err := uuid.Parse(activityTenant); err != nil {
				activityTenant = store.RestoreControlTenantID
			}
			err := w.proj.store.WithRestoreActivity(readCtx, activityTenant, uuid.NewString(),
				"worker", "projection-tail", func(ownerCtx context.Context) error {
					// Fetching an event does not start its projection. If admission
					// fails before this callback, the batch still has exactly the
					// effects of its previous, fully checkpointed callbacks.
					batchEventStarted = true
					batchEventPending = true
					var erased bool
					if err := retryWhileBusy(ownerCtx, func() (err error) {
						erased, err = w.proj.retainedSourceErased(ownerCtx, w.log, e)
						return err
					}); err != nil {
						return w.persistFailure(ownerCtx, e.Sequence, err)
					}
					if erased {
						if err := advance(ownerCtx, e); err != nil {
							return w.persistFailure(ownerCtx, e.Sequence, err)
						}
						w.applied.Store(e.Sequence)
						batchEventPending = false
						return nil
					}
					if err := secretAuthority.quarantinePlan.recordForEvent(ownerCtx, nil, e, quarantine); err != nil {
						return w.persistFailure(ownerCtx, e.Sequence, err)
					}
					if err := dynamicSecretAuthority.quarantinePlan.recordForEvent(ownerCtx, nil, e, quarantine); err != nil {
						return w.persistFailure(ownerCtx, e.Sequence, err)
					}
					quarantined, err := quarantine.skip(ownerCtx, e)
					if err != nil {
						return w.persistFailure(ownerCtx, e.Sequence, err)
					}
					if quarantined {
						if quarantine.lastAppliedEventSequence == e.Sequence && e.Sequence != 0 {
							if err := retryWhileBusy(ownerCtx, func() error {
								return w.proj.applyEventProjections(ownerCtx, e)
							}); err != nil {
								return w.persistFailure(ownerCtx, e.Sequence, err)
							}
						}
						if err := advance(ownerCtx, e); err != nil {
							return w.persistFailure(ownerCtx, e.Sequence, err)
						}
						w.applied.Store(e.Sequence)
						batchEventPending = false
						return nil
					}
					// The lifecycle authorities observe each event once; only the store
					// steps below are retried.
					skip, err := secretAuthority.skip(e)
					if err == nil {
						var skipDynamicSecret bool
						skipDynamicSecret, err = dynamicSecretAuthority.skip(e)
						skip = skip || skipDynamicSecret
					}
					if err != nil {
						confined, quarantineErr := quarantine.confineApplyFailure(ownerCtx, nil, e, err)
						if quarantineErr != nil {
							return w.persistFailure(ownerCtx, e.Sequence, errors.Join(err, quarantineErr))
						}
						if !confined {
							return w.persistFailure(ownerCtx, e.Sequence, err)
						}
						if err := advance(ownerCtx, e); err != nil {
							return w.persistFailure(ownerCtx, e.Sequence, err)
						}
						w.applied.Store(e.Sequence)
						batchEventPending = false
						return nil
					}
					if err := retryWhileBusy(ownerCtx, func() error {
						switch {
						case skip:
							return w.proj.applyEventProjections(ownerCtx, e)
						case isTenantLifecycleEventType(e.Type):
							return w.proj.holdFailedErasure(ownerCtx, e, func() error {
								return w.proj.ApplyRetainedTenantLifecycle(ownerCtx, e)
							})
						default:
							// The command side can project before this durable consumer ACKs
							// the same event. Use retained-history replay semantics for the
							// tail only; direct command projection still refuses a duplicate
							// decision.
							return w.proj.Apply(governanceDecisionHistoryReplay(ownerCtx), e)
						}
					}); err != nil {
						confined, quarantineErr := quarantine.confineApplyFailure(ownerCtx, nil, e, err)
						if quarantineErr != nil {
							return w.persistFailure(ownerCtx, e.Sequence, errors.Join(err, quarantineErr))
						}
						if !confined {
							return w.persistFailure(ownerCtx, e.Sequence, err)
						}
					}
					// Advance the projection checkpoint as the tail applies out-of-band events
					// (SPINE-007), so the boot catch-up watermark stays current and a restart
					// resumes from the tail's position rather than re-replaying. If the advance
					// fails, this invocation stops and records the sequence: acknowledging a
					// message whose durable PostgreSQL cursor did not move would let the stream
					// cursor get ahead of the read model.
					if err := advance(ownerCtx, e); err != nil {
						return w.persistFailure(ownerCtx, e.Sequence, err)
					}
					w.applied.Store(e.Sequence)
					batchEventPending = false
					return nil
				})
			if err == nil {
				batchEventPending = false
			}
			return err
		})
	// A malformed stored envelope fails before TailFrom can invoke the callback,
	// so the callback path above has no Event.Sequence to persist. Only that typed
	// pre-callback error is made durable here. Fetch and ACK transport failures do
	// not mean the read model rejected an event and remain retry-only.
	return w.persistEnvelopeDecodeFailure(runCtx, tailErr)
}

func (w *TailWorker) persistEnvelopeDecodeFailure(ctx context.Context, err error) error {
	var decodeErr *events.EnvelopeDecodeError
	if errors.As(err, &decodeErr) {
		return w.persistFailure(ctx, decodeErr.Sequence, err)
	}
	return err
}

// persistFailure records a poison before this Run invocation returns. It uses a
// short fresh deadline because the projection operation may have consumed its own
// request deadline; a canceled worker shutdown is not a poison and is left clean.
// tailBusyBudget bounds how long the tail retries one store step while the
// store reports itself busy: a pool at capacity, or another session holding
// the tenant's event-protection lock (an append, a custody check). The read
// model did not reject the event, so a momentary busy store is waited out
// rather than recorded as a tail failure; one busy past the budget is recorded
// and stops the worker, as before.
const tailBusyBudget = 5 * time.Second

func retryWhileBusy(ctx context.Context, step func() error) error {
	wait := 20 * time.Millisecond
	deadline := time.Now().Add(tailBusyBudget)
	for {
		err := step()
		if err == nil || !errors.Is(err, store.ErrDatastoreBusy) || !time.Now().Before(deadline) {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
		wait = min(2*wait, 500*time.Millisecond)
	}
}

func (w *TailWorker) persistFailure(ctx context.Context, seq uint64, projectionErr error) error {
	if ctx.Err() != nil {
		return projectionErr
	}
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := w.proj.store.RecordProjectionTailFailure(recordCtx, seq, projectionErr); err != nil {
		return errors.Join(projectionErr,
			fmt.Errorf("projections: persist tail failure at seq %d: %w", seq, err))
	}
	return projectionErr
}

// syncAppliedCheckpoint folds the durable projection checkpoint into the
// process-local watermark. The read model lives in PostgreSQL and survives a clean
// restart; without this max(), a fresh worker starts at zero and its lag metric
// counts already-projected historical events as if they were still pending.
func (w *TailWorker) syncAppliedCheckpoint(ctx context.Context) error {
	checkpoint, err := w.proj.store.ProjectionCheckpoint(ctx)
	if err != nil {
		return fmt.Errorf("projections: read tail checkpoint: %w", err)
	}
	for {
		applied := w.applied.Load()
		if checkpoint <= applied {
			return nil
		}
		if w.applied.CompareAndSwap(applied, checkpoint) {
			return nil
		}
	}
}

// sampleLagLoop periodically samples projection lag into the sampler until ctx is
// canceled, so the lag gauge reflects a stuck or catching-up projection even when no
// new events are arriving.
func (w *TailWorker) sampleLagLoop(ctx context.Context) {
	t := time.NewTicker(w.lagPeriod)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if lag, err := w.Lag(ctx); err == nil {
				w.sampler(float64(lag))
			}
		}
	}
}

// heldErasureRetryPeriod is how often a waiting customer erasure is tried again.
const heldErasureRetryPeriod = 15 * time.Second

func (w *TailWorker) retryHeldErasureLoop(ctx context.Context) {
	t := time.NewTicker(heldErasureRetryPeriod)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := w.RetryHeldErasures(ctx); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "a waiting customer erasure failed again", slog.String("error", err.Error()))
			}
		}
	}
}

// RetryHeldErasures tries each waiting erasure once. One that still fails keeps
// waiting and does not keep the others from being tried. The erasure removes its
// own waiting row when it succeeds.
func (w *TailWorker) RetryHeldErasures(ctx context.Context) error {
	waiting, err := w.proj.store.HeldTenantErasures(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, held := range waiting {
		e, found, err := w.log.EventByID(ctx, held.EventID)
		if err == nil && (!found || e.Sequence != held.Sequence || e.TenantID != held.TenantID || e.Type != EventTenantOffboarded) {
			err = errors.New("projections: the retained erasure event is not the one that waits")
		}
		if err == nil {
			err = w.proj.store.WithRestoreActivity(ctx, held.TenantID, uuid.NewString(), "worker", "held-erasure",
				func(owned context.Context) error { return w.proj.ApplyRetainedTenantLifecycle(owned, e) })
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("tenant %s: %w", held.TenantID, err))
			if recordErr := w.proj.store.HoldTenantErasure(ctx, held.TenantID, held.EventID, held.Sequence, held.Step); recordErr != nil {
				failures = append(failures, recordErr)
			}
		}
	}
	return errors.Join(failures...)
}

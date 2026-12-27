// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Some deliveries spend most of their time waiting for something outside this
// installation, such as a DNS record to appear at a zone's name servers. Such a
// destination takes more rows at once, and while one waits it holds no database
// session, lock or place among the few that may work at the same time.

const (
	// stopGrace is how long a delivery that is past its wait may still take to
	// finish its calls after the control plane began to stop.
	stopGrace = 10 * time.Second
	// stoppedRetryDelay is when a delivery that a stop interrupted is due.
	stoppedRetryDelay = 10 * time.Second
)

// ErrDeliveryStopped ends a delivery that cannot go on now, because the control
// plane is stopping or the tenant was sealed during its wait. It goes on later.
var ErrDeliveryStopped = errors.New("orchestrator: the delivery stops here and goes on later")

type waitingDestination struct {
	destination        string
	perLane, perTenant int
	slots              chan struct{}
	stop               chan struct{}
	once               sync.Once
}

// WithWaitingDestination lets destination hold perLane rows of one receiver and
// perTenant rows of one tenant in flight, of which at most active work at any
// moment; the others wait in WhileWaiting. A Vault readback keeps the ordinary
// limits.
func WithWaitingDestination(destination string, perLane, perTenant, active int) Option {
	return func(o *Outbox) {
		if destination != "" && perLane > 0 && perTenant > 0 && active > 0 {
			o.waiting = &waitingDestination{destination: destination, perLane: perLane, perTenant: perTenant,
				slots: make(chan struct{}, active), stop: make(chan struct{})}
		}
	}
}

// WithResumableDestinations names the destinations whose handler claims its
// effect with DoResumableEffect, so that lease recovery gives back an attempt
// that never began it.
func WithResumableDestinations(destinations ...string) Option {
	return func(o *Outbox) { o.resumableDestinations = append(o.resumableDestinations, destinations...) }
}

// Waits reports that deliveries to destination may wait for hours.
func (o *Outbox) Waits(destination string) bool {
	return o != nil && o.waiting != nil && o.waiting.destination == destination
}

// StopWaiting ends every wait in progress and lets no new delivery to a waiting
// destination start. Such a delivery stays queued without a spent attempt.
func (o *Outbox) StopWaiting() {
	if o != nil && o.waiting != nil {
		o.waiting.once.Do(func() { close(o.waiting.stop) })
	}
}

func (o *Outbox) waitingClaimLimits() (destination string, perLane, perTenant int) {
	if o.waiting == nil {
		return "", o.maxInFlightPerDestination, o.maxInFlightPerTenant
	}
	return o.waiting.destination, o.waiting.perLane, o.waiting.perTenant
}

type waiterKey struct{}

type waiter struct {
	outbox  *Outbox
	stopped <-chan struct{} // the dispatcher's own cancellation
}

func (w *waiter) stopping() bool {
	select {
	case <-w.stopped:
		return true
	case <-w.outbox.waiting.stop:
		return true
	default:
		return false
	}
}

// admitWaiting prepares the delivery of a claim to a waiting destination. The
// returned context outlives the dispatcher's own by stopGrace, so that the
// outcome of an interrupted delivery can still be recorded. release returns the
// place among the working deliveries.
func (o *Outbox) admitWaiting(ctx context.Context, claim claimedOutboxEntry) (context.Context, func(), error) {
	w := o.waiting
	if w == nil || claim.msg.Destination != w.destination || claim.msg.VaultRecoverySHA256 != "" {
		return ctx, func() {}, nil
	}
	held := &waiter{outbox: o, stopped: ctx.Done()}
	// A refusal is recorded even when the dispatcher's context has ended.
	refuse := func() (context.Context, func(), error) {
		return context.WithoutCancel(ctx), func() {}, DeferDeliveryUntil(ErrDeliveryStopped, o.clockNow().Add(stoppedRetryDelay))
	}
	if held.stopping() {
		return refuse()
	}
	select {
	case w.slots <- struct{}{}:
	case <-ctx.Done():
		return refuse()
	case <-w.stop:
		return refuse()
	}
	detached, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stopAfter := context.AfterFunc(ctx, func() { time.AfterFunc(stopGrace, cancel) })
	return context.WithValue(detached, waiterKey{}, held), func() {
		stopAfter()
		cancel()
		<-w.slots
	}, nil
}

// WhileWaiting runs fn, a wait for something outside this installation, without
// the delivery's tenant service session and without its place among the working
// deliveries. The row's own receiver token stays, so the tenant cannot be
// suspended or erased meanwhile. fn must take any session it needs itself. A
// stop of the control plane cancels fn's context and returns ErrDeliveryStopped.
// Outside such a delivery fn simply runs.
func WhileWaiting(ctx context.Context, fn func(context.Context) error) error {
	held, _ := ctx.Value(waiterKey{}).(*waiter)
	if held == nil {
		return fn(ctx)
	}
	if held.stopping() {
		return ErrDeliveryStopped
	}
	o := held.outbox
	outside, resume, err := o.store.YieldTenantService(context.WithValue(ctx, waiterKey{}, (*waiter)(nil)))
	if err != nil {
		return err
	}
	<-o.waiting.slots
	waitCtx, cancel := context.WithCancel(outside)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-held.stopped:
		case <-o.waiting.stop:
		case <-waitCtx.Done():
		}
		cancel()
	}()
	err = fn(waitCtx)
	cancel()
	<-done
	o.waiting.slots <- struct{}{}
	if resumeErr := resume(ctx); resumeErr != nil {
		return errors.Join(err, resumeErr)
	}
	if err != nil && held.stopping() {
		return errors.Join(ErrDeliveryStopped, err)
	}
	return err
}

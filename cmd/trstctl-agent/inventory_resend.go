// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/transport"
)

// inventoryResendDelays space out the tries of a report that the control plane did not
// take: seconds first, then minutes, and then the next scan reports anew.
var inventoryResendDelays = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second,
	45 * time.Second, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute}

// inventoryResender sends an inventory report again when the control plane answered
// Unavailable or ResourceExhausted. It keeps the report, so nothing is scanned twice,
// and waits beside the caller, so no other work of the agent is held up. A newer
// report of the same source replaces the one that waits.
type inventoryResender struct {
	agent.ChannelClient
	ctx    context.Context
	delays []time.Duration

	mu      sync.Mutex
	waiting map[string]*deferredReport
	workers sync.WaitGroup
}

// newInventoryResender resends over ch until ctx ends; call wait after canceling it.
func newInventoryResender(ctx context.Context, ch agent.ChannelClient) *inventoryResender {
	return &inventoryResender{ChannelClient: ch, ctx: ctx, delays: inventoryResendDelays, waiting: map[string]*deferredReport{}}
}

func (r *inventoryResender) wait() { r.workers.Wait() }

// deferredReport is the error of a report that is sent again later.
type deferredReport struct {
	cause  error
	cancel context.CancelFunc

	mu   sync.Mutex
	sent bool
	then []func()
}

func (d *deferredReport) Error() string {
	return "the control plane did not take the report, so the agent sends it again: " + d.cause.Error()
}

func (d *deferredReport) Unwrap() error { return d.cause }

// WhenSent runs fn once the control plane has taken the report.
func (d *deferredReport) WhenSent(fn func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sent {
		fn()
		return
	}
	d.then = append(d.then, fn)
}

func (d *deferredReport) delivered() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sent = true
	for _, fn := range d.then {
		fn()
	}
}

func sendAgain(err error) bool {
	switch status.Code(err) {
	case codes.Unavailable, codes.ResourceExhausted:
		return true
	}
	return transport.RetryAfter(err) > 0
}

func (r *inventoryResender) ReportInventory(ctx context.Context, req *agent.InventoryRequest) (*agent.InventoryResponse, error) {
	r.drop(req.SourceKind)
	resp, err := r.ChannelClient.ReportInventory(ctx, req)
	if err == nil || !sendAgain(err) || r.ctx.Err() != nil {
		return resp, err
	}
	resendCtx, cancel := context.WithCancel(r.ctx)
	later := &deferredReport{cause: err, cancel: cancel}
	r.mu.Lock()
	r.waiting[req.SourceKind] = later
	r.mu.Unlock()
	r.workers.Add(1)
	go func() {
		defer r.workers.Done()
		defer cancel()
		r.resend(resendCtx, req, later)
	}()
	return nil, later
}

// drop forgets the waiting report of a source: a newer one says what the host holds now.
func (r *inventoryResender) drop(source string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old := r.waiting[source]; old != nil {
		old.cancel()
		delete(r.waiting, source)
	}
}

func (r *inventoryResender) resend(ctx context.Context, req *agent.InventoryRequest, later *deferredReport) {
	err := later.cause
	for _, delay := range r.delays {
		// Half fixed, half random, so a fleet that was refused together does not return together.
		wait := delay/2 + rand.N(delay/2+1) // #nosec G404 -- retry jitter, not a secret (CWE-338)
		if asked := transport.RetryAfter(err); asked > wait {
			wait = asked
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		sendCtx, stop := inventoryScanContext(ctx)
		var resp *agent.InventoryResponse
		resp, err = r.ChannelClient.ReportInventory(sendCtx, req)
		stop()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			fmt.Printf("trstctl-agent: the %s report was taken on a later try (%d findings, run %s, rejected %d)\n", req.SourceKind, resp.Recorded, resp.RunID, resp.Rejected)
			later.delivered()
			return
		}
		if !sendAgain(err) {
			break
		}
	}
	fmt.Fprintf(os.Stderr, "trstctl-agent: the %s report was not taken and is given up; the next scan reports again: %v\n", req.SourceKind, err)
}

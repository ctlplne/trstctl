// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent"
)

// scriptedInventoryChannel answers each report with the next error of its script.
type scriptedInventoryChannel struct {
	agent.ChannelClient
	mu      sync.Mutex
	answers []error
	sent    []*agent.InventoryRequest
}

func (c *scriptedInventoryChannel) ReportInventory(_ context.Context, req *agent.InventoryRequest) (*agent.InventoryResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, req)
	if len(c.sent) <= len(c.answers) && c.answers[len(c.sent)-1] != nil {
		return nil, c.answers[len(c.sent)-1]
	}
	return &agent.InventoryResponse{RunID: "run", Recorded: len(req.Findings)}, nil
}

// A report that is told to come again is sent again, the same report, while the caller goes on.
func TestInventoryReportIsSentAgainWhenTheControlPlaneAsks(t *testing.T) {
	ch := &scriptedInventoryChannel{answers: []error{status.Error(codes.Unavailable, "inventory is being recorded; retry the same report"),
		status.Error(codes.ResourceExhausted, "overloaded"), nil}}
	ctx, cancel := context.WithCancel(t.Context())
	r := newInventoryResender(ctx, ch)
	defer r.wait()
	defer cancel()
	r.delays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	req := &agent.InventoryRequest{SourceKind: "ssh", Findings: []agent.InventoryFinding{{Ref: "a"}}}
	_, err := r.ReportInventory(t.Context(), req)
	var later *deferredReport
	if !errors.As(err, &later) {
		t.Fatalf("first answer: %v", err)
	}
	taken := make(chan struct{})
	later.WhenSent(func() { close(taken) })
	select {
	case <-taken:
	case <-time.After(5 * time.Second):
		t.Fatal("the report was not sent again")
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if len(ch.sent) != 3 || ch.sent[1] != req || ch.sent[2] != req {
		t.Fatalf("sent %d reports", len(ch.sent))
	}
}

// A refusal that no retry changes is final, and a newer report replaces a waiting one.
func TestInventoryResendKeepsOnlyTheNewestAndOnlyWhatCanSucceed(t *testing.T) {
	ch := &scriptedInventoryChannel{answers: []error{status.Error(codes.InvalidArgument, "bad"), status.Error(codes.Unavailable, "busy")}}
	ctx, cancel := context.WithCancel(t.Context())
	r := newInventoryResender(ctx, ch)
	r.delays = []time.Duration{time.Hour}
	req := &agent.InventoryRequest{SourceKind: "ssh"}
	var later *deferredReport
	if _, err := r.ReportInventory(t.Context(), req); errors.As(err, &later) || status.Code(err) != codes.InvalidArgument {
		t.Fatalf("refusal: %v", err)
	}
	if _, err := r.ReportInventory(t.Context(), req); !errors.As(err, &later) {
		t.Fatalf("busy: %v", err)
	}
	if _, err := r.ReportInventory(t.Context(), req); err != nil {
		t.Fatalf("newer report: %v", err)
	}
	done := make(chan struct{})
	go func() { r.wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the replaced report still waits")
	}
	cancel()
}

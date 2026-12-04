// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/observe"
)

type batchReporter struct {
	sizes   []int
	failOn  int // 1-based call that fails; 0 never
	calls   int
	lastErr error
}

func (r *batchReporter) ReportInventory(_ context.Context, _ agent.ChannelClient, _ string, f []agent.InventoryFinding) (*agent.InventoryResponse, error) {
	r.calls++
	if r.calls == r.failOn {
		return nil, errors.New("rejected")
	}
	r.sizes = append(r.sizes, len(f))
	return &agent.InventoryResponse{Recorded: len(f)}, nil
}

func fillAggregate(n int) *observe.Aggregate {
	agg := observe.NewAggregate(4096)
	for i := 0; i < n; i++ {
		agg.Add(observe.Event{
			Server: netip.MustParseAddrPort(fmt.Sprintf("10.0.%d.%d:443", i/250, i%250+1)),
			Client: netip.MustParseAddr("10.9.9.9"),
			At:     time.Now(),
			Obs:    observe.Observation{Protocol: "tls", TLSVersion: "TLSv1.3"},
		})
	}
	return agg
}

// C0258: changed items go in batches under the control plane's limit, and the
// items of a failed batch are sent again with the next report.
func TestC0258ObservationsGoInBatchesAndFailedBatchesRequeue(t *testing.T) {
	agg := fillAggregate(1200)
	ok := &batchReporter{}
	if err := reportObservations(context.Background(), ok, nil, "eth0", agg, observe.Stats{}); err != nil {
		t.Fatal(err)
	}
	if len(ok.sizes) != 3 || ok.sizes[0] != 500 || ok.sizes[1] != 500 || ok.sizes[2] != 200 {
		t.Fatalf("batch sizes = %v, want 500/500/200", ok.sizes)
	}

	agg = fillAggregate(1200)
	bad := &batchReporter{failOn: 2}
	if err := reportObservations(context.Background(), bad, nil, "eth0", agg, observe.Stats{}); err == nil {
		t.Fatal("a failed batch was not reported as an error")
	}
	retry := &batchReporter{}
	if err := reportObservations(context.Background(), retry, nil, "eth0", agg, observe.Stats{}); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, n := range retry.sizes {
		total += n
	}
	if total != 700 {
		t.Fatalf("retry sent %d items, want the 700 of the failed and later batches", total)
	}
}

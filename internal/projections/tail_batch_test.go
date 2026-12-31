// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A shared batch can have a completed projection before it discovers a
// key-state mutation. It must settle the completed work, release its grant,
// and take exclusive admission for the mutation. A second ordinary event
// exercises the return to shared admission after the exclusive retry.
func TestTailWorkerSharedBatchYieldsToExclusiveOffboard(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for _, id := range []string{tenantA, tenantB} {
		if _, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: id, Data: tenantRegistered(id)}); err != nil {
			t.Fatal(err)
		}
	}
	p := projections.New(s)
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	var last uint64
	for _, e := range []events.Event{
		{Type: projections.EventOwnerCreated, TenantID: tenantA, Data: ownerCreated("00000000-0000-0000-0000-0000000000a1", "first")},
		{Type: projections.EventTenantOffboarded, TenantID: tenantB, Data: []byte(`{"rows_deleted":0}`)},
		{Type: projections.EventOwnerCreated, TenantID: tenantA, Data: ownerCreated("00000000-0000-0000-0000-0000000000a2", "last")},
	} {
		committed, err := log.Append(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		last = committed.Sequence
	}
	worker := projections.NewTailWorker(log, p, nil, time.Second)
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	for worker.Applied() < last {
		select {
		case err := <-done:
			t.Fatalf("tail exited after sequence %d: %v", worker.Applied(), err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("tail shutdown: %v", err)
	}
	health, err := s.ProjectionTailHealth(t.Context())
	if err != nil || health.AppliedSequence != last || health.FailedSequence != 0 {
		t.Fatalf("checkpoint=%+v error=%v", health, err)
	}
	if _, err := s.GetTenant(t.Context(), tenantB); !store.IsNotFound(err) {
		t.Fatalf("offboard crossed shared admission: %v", err)
	}
	if n := ownerCount(t, s, tenantA); n != 2 {
		t.Fatalf("expected both A owners around B's offboard, got %d", n)
	}
	for _, id := range []string{tenantA, tenantB, store.RestoreControlTenantID} {
		var open int
		err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM trstctl_recovery.restore_activity_tokens
			WHERE tenant_id=$1 AND lane IN ('projection-tail','projection-tail-batch') AND phase='started'`, id).Scan(&open)
		if err != nil || open != 0 {
			t.Fatalf("tenant %s has %d unfinished restore starts: %v", id, open, err)
		}
	}
}

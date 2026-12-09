// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Cancel as the per-event activity starts, before its SQL batch can commit.
// The enclosing batch already owns a durable token at this point.
type cancelTailEventStart struct {
	cancel context.CancelFunc
	hit    atomic.Bool
}

func (t *cancelTailEventStart) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (*cancelTailEventStart) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (t *cancelTailEventStart) TraceBatchStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	for _, q := range data.Batch.QueuedQueries {
		if strings.Contains(q.SQL, "INSERT INTO trstctl_recovery.restore_activity_tokens") &&
			len(q.Arguments) >= 4 && q.Arguments[3] == "projection-tail" && t.hit.CompareAndSwap(false, true) {
			t.cancel()
		}
	}
	return ctx
}
func (*cancelTailEventStart) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (*cancelTailEventStart) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData)     {}

func TestTailWorkerCancellationBeforeEventAdmissionSettlesBatch(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	if _, err := log.Append(t.Context(), events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegistered("Acme")}); err != nil {
		t.Fatal(err)
	}
	p := projections.New(s)
	if err := p.ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	before, err := s.ProjectionCheckpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(t.Context(), events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA,
		Data: ownerCreated("00000000-0000-0000-0000-0000000000c9", "unstarted owner")}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	tracer := &cancelTailEventStart{cancel: cancel}
	traced, err := store.Open(t.Context(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer traced.Close()
	stopped := projections.NewTailWorker(log, projections.New(traced), nil, time.Second).Run(ctx)
	if !tracer.hit.Load() || stopped == nil {
		t.Fatalf("per-event cancellation not observed: hit=%v worker=%v", tracer.hit.Load(), stopped)
	}
	after, err := s.ProjectionCheckpoint(t.Context())
	if err != nil || after != before || ownerCount(t, s, tenantA) != 0 {
		t.Fatalf("unadmitted event changed the read model: checkpoint %d -> %d, err=%v", before, after, err)
	}
	var unresolved int
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM trstctl_recovery.restore_activity_tokens
		WHERE tenant_id IN ($1,$2) AND lane IN ('projection-tail-batch','projection-tail') AND phase='started'`,
		store.RestoreControlTenantID, tenantA).Scan(&unresolved); err != nil || unresolved != 0 {
		t.Fatalf("unadmitted event left %d unresolved restore tokens, err=%v worker=%v", unresolved, err, stopped)
	}
}

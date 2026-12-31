// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type replayOwnerTrace struct {
	begins, separate int
}

func (r *replayOwnerTrace) observe(sql string) {
	if !strings.Contains(sql, "set_config('trstctl.key_state_owner'") {
		return
	}
	if strings.HasPrefix(sql, "BEGIN; ") && strings.Contains(sql, "SET LOCAL ROLE trstctl_app") &&
		strings.Contains(sql, "set_config('trstctl.tenant_id', '"+tenantA+"'") &&
		strings.Contains(sql, "pg_try_advisory_xact_lock_shared(") && !strings.Contains(sql, "synchronous_commit") {
		r.begins++
	} else {
		r.separate++
	}
}

func (r *replayOwnerTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	r.observe(d.SQL)
	return ctx
}
func (*replayOwnerTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (*replayOwnerTrace) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (r *replayOwnerTrace) TraceBatchQuery(_ context.Context, _ *pgx.Conn, d pgx.TraceBatchQueryData) {
	r.observe(d.SQL)
}
func (*replayOwnerTrace) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

// Reapplying an ordinary event must still bind an owner for each transaction.
// The marker can travel with the tenant setup without borrowing the producer's
// permission to defer its commit flush.
func TestReplaySetsOwnerAtTenantBegin(t *testing.T) {
	s := newStore(t)
	ctx := store.LeaveFlushToDelivery(t.Context())
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "replay"}); err != nil {
		t.Fatal(err)
	}
	log := openLog(t)
	e, err := log.Append(ctx, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA,
		Data: ownerCreated("00000000-0000-0000-0000-0000000000c2", "owner")})
	if err != nil {
		t.Fatal(err)
	}
	trace := &replayOwnerTrace{}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(trace))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	p := projections.New(reader)
	for range 2 {
		if err := p.Apply(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if n := ownerCount(t, s, tenantA); n != 1 {
		t.Fatalf("replayed owner count = %d, want 1", n)
	}
	if trace.begins != 2 || trace.separate != 0 {
		t.Fatalf("expected both owner bindings in tenant BEGIN, got %d there and %d outside", trace.begins, trace.separate)
	}
}

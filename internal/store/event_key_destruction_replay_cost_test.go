// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

type destructionReplayPlanTracer struct {
	setupTracer
	query capturedQuery
}

func (r *destructionReplayPlanTracer) capture(sql string, args []any) {
	if strings.Contains(sql, "FROM outbox") {
		r.query = capturedQuery{sql: sql, args: append([]any(nil), args...)}
	}
}

func (r *destructionReplayPlanTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	r.capture(data.SQL, data.Args)
	return r.setupTracer.TraceQueryStart(ctx, conn, data)
}

func (r *destructionReplayPlanTracer) TraceBatchQuery(ctx context.Context, conn *pgx.Conn, data pgx.TraceBatchQueryData) {
	r.capture(data.SQL, data.Args)
	r.setupTracer.TraceBatchQuery(ctx, conn, data)
}

// The witness is read afresh for each event, in a fenced tenant transaction.
// Both reads must recheck their admission immediately before committing.
func TestEventKeyDestructionReplayChecksTenantAndGrantInOneRead(t *testing.T) {
	s, tracer := tracedStore(t)
	seedTwoTenants(t, s)
	err := s.WithGlobalKeyStateAdmission(t.Context(), store.KeyStateShared, func(ctx context.Context) error {
		tracer.take()
		tracer.takeBatched()
		for range 2 {
			if seq, err := s.PendingEventKeyDestructionSequence(ctx, tenantA); err != nil || seq != 0 {
				t.Fatalf("empty tenant witness = %d, %v", seq, err)
			}
			sent, batch := tracer.take(), tracer.takeBatched()
			if len(sent) != 1 || sent[0] != "[batch]" {
				t.Fatalf("replay witness took %d round trips, want one tenant batch", len(sent))
			}
			want := []string{"begin read only", "pg_advisory_xact_lock_shared(", "SET LOCAL ROLE trstctl_app",
				"set_config('trstctl.tenant_id', $1, true)", "WHERE tenant_id=$1 AND destination='" + store.EventKeyDestructionDestination + "'",
				"pg_try_advisory_xact_lock_shared(", "commit"}
			if len(batch) != len(want) {
				t.Fatalf("unexpected replay witness batch %q", batch)
			}
			for i, part := range want {
				if !strings.Contains(batch[i], part) {
					t.Fatalf("replay witness statement %d = %q, want %q", i, batch[i], part)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Every replayed event checks for a later, committed tenant offboard. A busy
// issuance queue must not turn that lookup into a scan of the tenant's jobs.
func TestEventKeyDestructionReplayReadsOnlyItsDeliveryLane(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id,destination,idempotency_key,payload,status)
			SELECT $1,'ca.issue','replay-cost-' || n,'{}','delivered'
			FROM generate_series(1, 16384) n`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE outbox"); err != nil {
		t.Fatal(err)
	}
	rec := &destructionReplayPlanTracer{}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if skip, err := reader.PendingEventKeyDestructionAfter(ctx, tenantA, 1); err != nil || skip {
		t.Fatalf("ordinary deliveries returned an offboard witness: skip=%v err=%v", skip, err)
	}
	if rec.query.sql == "" {
		t.Fatal("replay did not read the outbox")
	}
	pages := genericTenantPlanBuffers(t, s, rec.query)
	t.Logf("checking 16,384 unrelated jobs touched %d buffers", pages)
	if pages > 16 {
		t.Fatalf("replay touched %d buffers with no destruction jobs, want at most 16", pages)
	}
}

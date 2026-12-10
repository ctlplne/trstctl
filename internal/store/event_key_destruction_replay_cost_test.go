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

func (r *destructionReplayPlanTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FROM outbox") {
		r.query = capturedQuery{sql: data.SQL, args: append([]any(nil), data.Args...)}
	}
	return ctx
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

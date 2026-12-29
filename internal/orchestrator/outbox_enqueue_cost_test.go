// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// outboxTracer records the messages that carry an outbox statement.
type outboxTracer struct {
	mu   sync.Mutex
	sent []string
}

func (r *outboxTracer) record(statements ...string) {
	message := strings.Join(statements, " ; ")
	if !strings.Contains(message, "outbox") {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, message)
}

func (r *outboxTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	r.record(d.SQL)
	return ctx
}
func (r *outboxTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (r *outboxTracer) TraceBatchStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceBatchStartData) context.Context {
	var statements []string
	for _, q := range d.Batch.QueuedQueries {
		statements = append(statements, q.SQL)
	}
	r.record(statements...)
	return ctx
}
func (r *outboxTracer) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (r *outboxTracer) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData)     {}

// The lock for a receiver key and the insert that it protects are one message: every
// identity transition with an effect sends them while its transaction is open.
func TestEnqueueIfAbsentLocksAndInsertsInOneRoundTrip(t *testing.T) {
	newStore(t) // an empty database
	tracer := &outboxTracer{}
	s, err := store.Open(t.Context(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	box := orchestrator.NewOutbox(s)
	const tenant = "11111111-1111-1111-1111-111111111111"
	entry := orchestrator.Entry{TenantID: tenant, Destination: "connector.deploy", IdempotencyKey: "one-effect", Payload: []byte(`{}`)}
	if err := s.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
		inserted, err := box.EnqueueIfAbsent(t.Context(), tx, entry)
		if err == nil && !inserted {
			t.Error("the first enqueue did not insert")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(tracer.sent) != 1 || !strings.Contains(tracer.sent[0], "pg_advisory_xact_lock") || !strings.Contains(tracer.sent[0], "INSERT INTO outbox") {
		t.Fatalf("an enqueue sent %q", tracer.sent)
	}
}

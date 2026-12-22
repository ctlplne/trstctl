// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestTenantPoisonQuarantineSeesPeerAfterEarlierHealthyEvent(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, os.Getenv("TRSTCTL_STORE_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const tenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if _, err := st.SystemPool().Exec(ctx,
		`DELETE FROM projection_tenant_quarantines WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	q := newTenantPoisonQuarantine(st)
	first := events.Event{Sequence: 1, Type: EventOwnerCreated, TenantID: tenant, Data: json.RawMessage(`{}`)}
	if skip, err := q.skip(ctx, first); err != nil || skip {
		t.Fatalf("initial healthy event skipped=%v err=%v", skip, err)
	}
	// A second projector can discover an older poisoned event after this worker
	// cached a healthy answer. Its durable quarantine must take effect here.
	if err := st.RecordProjectionTenantQuarantine(ctx, tenant, 1, "nul_text"); err != nil {
		t.Fatal(err)
	}
	second := events.Event{Sequence: 2, Type: EventOwnerCreated, TenantID: tenant, Data: json.RawMessage(`{}`)}
	if skip, err := q.skip(ctx, second); err != nil || !skip {
		t.Fatalf("peer quarantine not observed: skipped=%v err=%v", skip, err)
	}
}

func TestTenantPoisonQuarantineRechecksAfterOffboard(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, os.Getenv("TRSTCTL_STORE_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const tenant = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	if _, err := st.SystemPool().Exec(ctx,
		`DELETE FROM projection_tenant_quarantines WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordProjectionTenantQuarantine(ctx, tenant, 2, "nul_text"); err != nil {
		t.Fatal(err)
	}
	q := newTenantPoisonQuarantine(st)
	offboard := events.Event{Sequence: 3, Type: EventTenantOffboarded, TenantID: tenant,
		Data: json.RawMessage(`{"rows_deleted":1}`)}
	if skip, err := q.skip(ctx, offboard); err != nil || skip {
		t.Fatalf("key-custody offboard skipped=%v err=%v", skip, err)
	}
	// OffboardTenant removes the marker with the rest of its tenant rows. A
	// later registration of the same UUID starts a new lifecycle in the log.
	if _, err := st.SystemPool().Exec(ctx,
		`DELETE FROM projection_tenant_quarantines WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	registered := events.Event{Sequence: 4, Type: EventTenantRegistered, TenantID: tenant,
		Data: json.RawMessage(`{"name":"new lifecycle"}`)}
	if skip, err := q.skip(ctx, registered); err != nil || skip {
		t.Fatalf("fresh registration after offboard skipped=%v err=%v", skip, err)
	}
}

type quarantineReads struct{ count int }

func (r *quarantineReads) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	r.count++
	return ctx
}
func (*quarantineReads) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Every start replays the whole history into the in-memory projections. Asking
// the database about the tenant again for every event made a restart, and with it
// a failover, slower the longer an installation had run.
func TestStartupReplayAsksAboutATenantOncePerInterval(t *testing.T) {
	ctx := t.Context()
	reads := &quarantineReads{}
	st, err := store.Open(ctx, os.Getenv("TRSTCTL_STORE_TEST_DSN"), store.WithQueryTracer(reads))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const tenant = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	clear := func() {
		if _, err := st.SystemPool().Exec(context.WithoutCancel(ctx),
			`DELETE FROM projection_tenant_quarantines WHERE tenant_id=$1`, tenant); err != nil {
			t.Fatal(err)
		}
	}
	clear()
	t.Cleanup(clear)
	q := newTenantPoisonQuarantine(st)
	q.remember = extensionReplayRecheck
	event := func(sequence uint64) events.Event {
		return events.Event{Sequence: sequence, Type: EventOwnerCreated, TenantID: tenant, Data: json.RawMessage(`{}`)}
	}
	const count = 5000
	before, started := reads.count, time.Now()
	for sequence := uint64(1); sequence <= count; sequence++ {
		if skip, err := q.skipForExtensions(ctx, event(sequence)); err != nil || skip {
			t.Fatalf("healthy event %d skipped=%v err=%v", sequence, skip, err)
		}
	}
	// One question takes a handful of statements.
	intervals := int(time.Since(started)/extensionReplayRecheck) + 1
	if sent := reads.count - before; sent == 0 || sent > 8*intervals {
		t.Fatalf("replaying %d events of one tenant sent %d statements in %d intervals", count, sent, intervals)
	}
	if err := st.RecordProjectionTenantQuarantine(ctx, tenant, 1, "nul_text"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(extensionReplayRecheck + 10*time.Millisecond)
	if skip, err := q.skipForExtensions(ctx, event(count+1)); err != nil || !skip {
		t.Fatalf("a peer's quarantine was not seen after the interval: skipped=%v err=%v", skip, err)
	}
}

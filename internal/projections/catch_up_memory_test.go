// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// catchUpReads catches up and returns how many envelopes that read.
func catchUpReads(t *testing.T, p *projections.Projector, log *events.Log) uint64 {
	t.Helper()
	before := log.SourceEnvelopesRead()
	if err := p.ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatalf("catch up: %v", err)
	}
	return log.SourceEnvelopesRead() - before
}

// readModelRows lists the rows that the events of these tests reach, without the
// times at which the database wrote them.
func readModelRows(t *testing.T, s *store.Store) []string {
	t.Helper()
	var rows []string
	for _, table := range []string{"tenants", "owners", "projection_tenant_quarantines"} {
		found, err := s.SystemPool().Query(context.Background(), "SELECT (to_jsonb(r) - 'created_at' - 'updated_at' - 'recorded_at')::text FROM "+table+" r") //trstctl:system-query — cross-tenant by design: the test compares every tenant's rows
		if err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		texts, err := pgx.CollectRows(found, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		for _, text := range texts {
			rows = append(rows, table+" "+text)
		}
	}
	slices.Sort(rows)
	return rows
}

// sameAsAFreshProcess compares what the running projector left with what a
// process derives that knows nothing.
func sameAsAFreshProcess(t *testing.T, s *store.Store, log *events.Log, after string) {
	t.Helper()
	running := readModelRows(t, s)
	if err := projections.New(s).Rebuild(t.Context(), log); err != nil {
		t.Fatalf("%s: rebuild: %v", after, err)
	}
	if fresh := readModelRows(t, s); !slices.Equal(running, fresh) {
		t.Fatalf("%s: the read model differs.\nrunning:\n%s\nfresh:\n%s", after, strings.Join(running, "\n"), strings.Join(fresh, "\n"))
	}
}

func appendOwner(t *testing.T, log *events.Log, tenantID, name string, version int) events.Event {
	t.Helper()
	return appendEvent(t, t.Context(), log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantID,
		SchemaVersion: version, Data: ownerCreated(uuid.NewString(), name)})
}

// A catch-up with nothing new reads nothing, and one after a few events of
// another tenant reads those, however long the history before them is.
func TestCatchUpReadsOnlyNewerEvents(t *testing.T) {
	var afterNew []uint64
	for _, size := range []int{40, 400} {
		s := newStore(t)
		log := openLog(t)
		appendEvent(t, t.Context(), log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegistered("a")})
		for i := range size {
			appendOwner(t, log, tenantA, fmt.Sprintf("owner-%d", i), 0)
		}
		p := projections.New(s)
		var reread []string
		p.OnCatchUpReread(func(reason string) { reread = append(reread, reason) })
		catchUpReads(t, p, log)
		for range 2 {
			if read := catchUpReads(t, p, log); read != 0 {
				t.Fatalf("history of %d: a catch-up with nothing new read %d envelopes", size, read)
			}
		}
		appendEvent(t, t.Context(), log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantB, Data: tenantRegistered("b")})
		appendOwner(t, log, tenantB, "one", 0)
		appendOwner(t, log, tenantB, "two", 0)
		read := catchUpReads(t, p, log)
		if read < 3 || read >= uint64(size) { // #nosec G115 -- a small number of this test (CWE-190)
			t.Fatalf("history of %d: a catch-up with 3 new events read %d envelopes", size, read)
		}
		afterNew = append(afterNew, read)
		if read := catchUpReads(t, p, log); read != 0 {
			t.Fatalf("history of %d: the catch-up after that read %d envelopes", size, read)
		}
		if len(reread) != 0 {
			t.Fatalf("history of %d: read the history again: %v", size, reread)
		}
		sameAsAFreshProcess(t, s, log, "newer events")
	}
	if afterNew[0] != afterNew[1] {
		t.Fatalf("3 new events cost %d envelopes on a short history and %d on a long one", afterNew[0], afterNew[1])
	}
}

// Whatever changes what an earlier catch-up learned makes the next one read the
// history again, and leaves the read model as a fresh process would.
func TestCatchUpReadsAgainWhenItsMemoryMayBeWrong(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	ctx := t.Context()
	for _, tenantID := range []string{tenantA, tenantB} {
		appendEvent(t, ctx, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantID, Data: tenantRegistered(tenantID)})
		appendOwner(t, log, tenantID, "first", 0)
	}
	p := projections.New(s)
	var reread []string
	p.OnCatchUpReread(func(reason string) { reread = append(reread, reason) })
	catchUp := func(step string, want ...string) {
		t.Helper()
		reread = nil
		catchUpReads(t, p, log)
		if !slices.Equal(reread, want) {
			t.Fatalf("%s: read again for %v, want %v", step, reread, want)
		}
	}
	expect := func(step string, want ...string) {
		t.Helper()
		catchUp(step, want...)
		sameAsAFreshProcess(t, s, log, step)
	}
	expect("start")

	// Another replica applies events and moves the checkpoint.
	other := projections.New(s)
	appendOwner(t, log, tenantA, "from-the-other-replica", 0)
	catchUpReads(t, other, log)
	appendOwner(t, log, tenantA, "later", 0)
	expect("second replica")

	// A record that cannot be applied stops one organization.
	poisoned := appendOwner(t, log, tenantB, "from-a-newer-release", 99)
	expect("quarantine")
	appendOwner(t, log, tenantB, "while-stopped", 0)
	expect("after the quarantine", projections.RereadQuarantineChanged)
	if read := catchUpReads(t, p, log); read != 0 {
		t.Fatalf("a standing quarantine made a catch-up with nothing new read %d envelopes", read)
	}

	// The operator resolves it; the rebuild that follows removes the marker.
	_, reason, found, err := s.ProjectionTenantQuarantineMarker(ctx, tenantB)
	if err != nil || !found {
		t.Fatalf("marker: found=%v err=%v", found, err)
	}
	resolution, err := projections.NewProjectionTenantQuarantineResolved(tenantB, poisoned.Sequence, reason, "change-1")
	if err != nil {
		t.Fatal(err)
	}
	appendEvent(t, ctx, log, resolution)
	// A catch-up does not lift the quarantine, in a running or in a new process.
	catchUp("resolution", projections.RereadQuarantineResolved)
	running := readModelRows(t, s)
	catchUpReads(t, projections.New(s), log)
	if fresh := readModelRows(t, s); !slices.Equal(running, fresh) {
		t.Fatalf("resolution: a new process changed the read model:\n%s", strings.Join(fresh, "\n"))
	}
	if err := projections.New(s).Rebuild(ctx, log); err != nil {
		t.Fatalf("rebuild after the resolution: %v", err)
	}
	expect("marker removed by the rebuild", projections.RereadQuarantineChanged)

	// The database is put back to an older state.
	tx, err := s.SystemPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetProjectionCheckpointTx(ctx, tx, 2); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	expect("older database", projections.RereadReadModelOlder)
}

// A rewrite replaces the history that an earlier catch-up read.
func TestCatchUpReadsAgainAfterAHistoryRewrite(t *testing.T) {
	s := newStore(t)
	log := openApplicationSecretRewriteLog(t)
	ctx := t.Context()
	appendEvent(t, ctx, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegistered("a")})
	appendOwner(t, log, tenantA, "alice", 0)
	p := projections.New(s)
	var reread []string
	p.OnCatchUpReread(func(reason string) { reread = append(reread, reason) })
	catchUpReads(t, p, log)

	if err := log.PseudonymizeSubject(ctx, tenantA, "alice", applicationSecretRewriteProofOptions()...); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	appendOwner(t, log, tenantA, "after-the-rewrite", 0)
	catchUpReads(t, p, log)
	if !slices.Equal(reread, []string{projections.RereadHistoryReplaced}) {
		t.Fatalf("read again for %v after a rewrite", reread)
	}
	running := readModelRows(t, s)
	catchUpReads(t, projections.New(s), log)
	if fresh := readModelRows(t, s); !slices.Equal(running, fresh) {
		t.Fatalf("a new process changed the read model after the rewrite:\n%s", strings.Join(fresh, "\n"))
	}
	if read := catchUpReads(t, p, log); read != 0 {
		t.Fatalf("a catch-up with nothing new after the rewrite read %d envelopes", read)
	}
}

// A stop brings the checkpoint to the end of the log and says so.
func TestCompleteReadModelReachesTheEndOfTheLog(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	appendEvent(t, t.Context(), log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegistered("a")})
	p := projections.New(s)
	catchUpReads(t, p, log)
	appendOwner(t, log, tenantA, "not-yet-checkpointed", 0)
	through, end, err := p.CompleteReadModel(t.Context(), log)
	if err != nil || through != 2 || end != 2 {
		t.Fatalf("complete read model = %d of %d, %v", through, end, err)
	}
	if reached, err := s.ProjectionRecoveryCursorsReached(t.Context(), end); err != nil || !reached {
		t.Fatalf("the recovery passes for older programs did not reach the end: %v %v", reached, err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	appendOwner(t, log, tenantA, "after-the-bound", 0)
	through, end, err = p.CompleteReadModel(canceled, log)
	if err == nil || through != 2 || end != 3 {
		t.Fatalf("a stop without time = %d of %d, %v", through, end, err)
	}
}

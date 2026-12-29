// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// A control plane that is killed leaves open starts behind. Each is settled when there
// is evidence of what became of it, and not before: an event is in the log or can no
// longer arrive, the read model is past what a projection was at, or the work ran again.
func TestActivityLedgerSettlesWhatAStoppedServerLeft(t *testing.T) {
	c := newPublishCutHarness(t, "")
	st, ctx := c.h.store, t.Context()
	control := store.RestoreControlTenantID
	open := func(tenant, kind, lane, eventID string, age time.Duration, phase string) string {
		t.Helper()
		operation := uuid.NewString()
		if _, err := st.SystemPool().Exec(ctx, `INSERT INTO trstctl_recovery.restore_activity_tokens
			(tenant_id,operation_id,activity_kind,lane,event_id,phase,started_at,terminal_at)
			VALUES ($1,$2,$3,$4,$5,$6,now()-$7::interval, CASE WHEN $6='terminal' THEN now() END)`,
			tenant, operation, kind, lane, eventID, phase, age); err != nil {
			t.Fatal(err)
		}
		return operation
	}
	phase := func(operation string) (phase string) {
		t.Helper()
		if err := st.SystemPool().QueryRow(ctx, `SELECT phase FROM trstctl_recovery.restore_activity_tokens WHERE operation_id=$1`, operation).Scan(&phase); err != nil {
			t.Fatal(err)
		}
		return phase
	}
	publish := func() events.Event {
		t.Helper()
		published, err := c.log.Append(ctx, c.event(t))
		if err != nil {
			t.Fatal(err)
		}
		return published
	}
	ledger := &activityLedger{store: st, log: c.log}
	pass := func(what string, want map[string]string) {
		t.Helper()
		if _, err := ledger.pass(ctx); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		for name, operation := range want {
			wanted := "terminal"
			if name[0] == '!' {
				wanted = "started"
			}
			if got := phase(operation); got != wanted {
				t.Errorf("%s: %s is %s, want %s", what, name, got, wanted)
			}
		}
	}

	// The harness has started a server of its own, which would count as a later start-up.
	if _, err := st.SystemPool().Exec(ctx, `DELETE FROM trstctl_recovery.restore_activity_tokens WHERE lane='server-build'`); err != nil {
		t.Fatal(err)
	}
	retained := publish()
	const old = 10 * time.Minute
	published := open(c.h.tenant, "ingress", "event-append", retained.ID, old, "started")
	missing := uuid.NewString()
	unpublished := open(c.h.tenant, "ingress", "event-append", missing, old, "started")
	itsProjection := open(c.h.tenant, "projection", "command-apply", missing, old, "started")
	awaitingReplay := open(c.h.tenant, "projection", "command-apply", retained.ID, old, "started")
	recent := open(c.h.tenant, "ingress", "event-append", uuid.NewString(), 2*time.Minute, "started")
	justStarted := open(c.h.tenant, "ingress", "event-append", retained.ID, time.Second, "started")
	tail := open(c.h.tenant, "worker", "projection-tail", "", old, "started")
	apply := open(c.h.tenant, "projection", "direct-apply", retained.ID, old, "started")
	backup := open(control, "backup", "full-backup", "", old, "started")
	lifetime := open(control, "build", "server-lifetime", "", old, "started")
	startup := open(control, "build", "server-build", "", old, "started")
	rotation := open(c.h.tenant, "maintenance", "tenant-domain-rotate", "", old, "started")
	step := open(control, "maintenance", "deployment-kek-step", "", old, "started")

	// Another replica still runs this one.
	owned := make(chan string)
	finish, done := make(chan struct{}), make(chan error, 1)
	go func() {
		operation := uuid.NewString()
		done <- st.WithRestoreActivity(context.Background(), control, operation, "build", "server-lifetime", func(context.Context) error {
			owned <- operation
			<-finish
			return nil
		})
	}()
	running := <-owned
	if _, err := st.SystemPool().Exec(ctx, `UPDATE trstctl_recovery.restore_activity_tokens SET started_at=now()-interval '1 day' WHERE operation_id=$1`, running); err != nil {
		t.Fatal(err)
	}

	pass("first pass", map[string]string{
		"the start of a retained event": published, "a backup": backup, "a stopped server": lifetime, "a step of a recorded rotation": step,
		"!an event that could still arrive": unpublished, "!its projection": itsProjection, "!a projection that replay settles": awaitingReplay,
		"!a recent start": recent, "!a start of this moment": justStarted, "!the tail behind the log": tail, "!an apply behind the log": apply,
		"!a start-up nobody finished": startup, "!a rotation nobody finished": rotation, "!a running server": running,
	})
	head := publish().Sequence
	if err := st.AdvanceProjectionCheckpoint(ctx, head); err != nil {
		t.Fatal(err)
	}
	pass("after the log moved on", map[string]string{
		"an event that can no longer arrive": unpublished, "its projection": itsProjection,
		"the tail": tail, "an apply": apply, "!a projection that replay settles": awaitingReplay,
		"!a recent start": recent, "!a start-up nobody finished": startup, "!a rotation nobody finished": rotation, "!a running server": running,
	})
	open(control, "build", "server-build", "", time.Minute, "terminal")
	open(c.h.tenant, "maintenance", "tenant-domain-rotate", "", time.Minute, "terminal")
	pass("after the work ran again", map[string]string{
		"a start-up": startup, "a rotation": rotation, "!a running server": running,
	})
	close(finish)
	if err := <-done; err != nil {
		t.Fatalf("the running server could not settle its own start: %v", err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/projections"
)

// A successful POST can be lost along with its only usable lookup key.
// Neither an empty Table API search nor a fresh approval authorizes a repeat.
func TestCMDBUncertainCreateSurvivesRebuildAndStop(t *testing.T) {
	for _, api := range []string{APITable, APIInstance} {
		t.Run(api, func(t *testing.T) {
			w := newWorld(t)
			sn := startStandIn(t, "127.0.0.1:0")
			settings := w.settings(sn, "custom fields")
			settings.API = api
			settings.Fields = []Field{{Column: "state", Value: "state", Ownership: OwnerTrstctl}}
			cert := w.certificate("lost-reply.example.test", nil)
			i := w.configure(sn, settings)
			sn.set(func(s *standIn) {
				s.loseAnswers = 1
				if api == APITable {
					s.maxLength = map[string]int{correlationField: 80}
				} else {
					s.readOnly[correlationField] = true
				}
			})
			w.run()
			id := only(t, sn)["sys_id"]
			if sn.written() != 1 || w.instance(i.ID).PausedUntil == nil {
				t.Fatal("expected one applied POST and a lost reply")
			}
			w.restart()
			_, err := w.s.Disable(w.ctx, w.tenant, i.ID)
			w.must(err)
			rebuild := func() {
				t.Helper()
				p := projections.New(w.st, projections.WithCanonicalEventSource(w.log), projections.WithEventProjection(NewProjection(w.st)))
				w.must(p.Rebuild(w.ctx, w.log))
				w.restart()
			}
			rebuild()
			w.ahead += time.Hour
			w.run()
			if sn.written() != 1 {
				t.Fatal("stopped instance tried again")
			}
			preview, err := w.s.Preview(w.ctx, w.tenant, i.ID)
			w.must(err)
			if len(preview.Records) != 1 || preview.Records[0].Action != StatusMissing || !strings.Contains(preview.Records[0].Note, "correlation_id") {
				t.Errorf("preview authorized a second create: %+v", preview)
			}
			if _, err = w.s.Enable(w.ctx, w.tenant, i.ID); err == nil {
				t.Fatal("spent approval enabled a stopped instance")
			}
			w.approveWrites(i.ID)
			_, err = w.s.Enable(w.ctx, w.tenant, i.ID)
			w.must(err)
			w.run()
			held, err := (Reader{w.st}).Item(w.ctx, w.tenant, i.ID, cert.ID)
			w.must(err)
			if sn.written() != 1 || held.Status != StatusMissing || held.SysID != "" || !strings.Contains(held.Error, "correlation_id") {
				t.Fatalf("after restart: writes=%d held=%+v", sn.written(), held)
			}
			rebuild()
			w.ahead += 2 * time.Hour
			w.run()
			if sn.written() != 1 {
				t.Fatal("a timer repeated a create after replay")
			}
			// An administrator verifies this CI independently, fixes the dictionary
			// and restores the complete key. Sync can now read it without POSTing.
			sn.set(func(s *standIn) { s.maxLength = nil; s.readOnly = map[string]bool{} })
			sn.edit(id, correlationField, correlation(w.tenant, cert.ID))
			_, err = w.s.SyncNow(w.ctx, w.tenant, i.ID)
			w.must(err)
			w.run()
			found, err := (Reader{w.st}).Item(w.ctx, w.tenant, i.ID, cert.ID)
			w.must(err)
			if sn.written() != 1 || found.SysID != id || found.Status != StatusSynced {
				t.Fatalf("recovery: writes=%d found=%+v", sn.written(), found)
			}
			rebuild()
			w.run()
			if sn.written() != 1 || len(sn.all()) != 1 {
				t.Fatal("rebuild repeated a recovered create")
			}
		})
	}
}

// Simulate two deliveries seeing no CI, then losing the winning process
// after it saved intent but before it reached the remote table.
func TestCMDBCreateReservationRequiresExplicitRecovery(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	cert := w.certificate("reservation.example.test", nil)
	i := w.configure(sn, w.settings(sn, "interrupted"))
	approval, err := w.s.writeAuthority(w.ctx, w.tenant, i)
	w.must(err)
	pass := delivery{Service: w.s, tenantID: w.tenant, approved: i, approvalID: approval}
	interrupted := func() error { return nil }
	result := make(chan error, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			result <- pass.create(w.ctx, cert.ID, interrupted)
		}()
	}
	close(start)
	first, second := <-result, <-result
	if (first == nil) == (second == nil) {
		t.Fatalf("one delivery must reserve the POST, got %v and %v", first, second)
	}
	if len(w.instance(i.ID).pendingCreates) != 1 {
		t.Fatal("lost the create reservation")
	}
	w.restart()
	w.run()
	item, err := (Reader{w.st}).Item(w.ctx, w.tenant, i.ID, cert.ID)
	w.must(err)
	if item.Status != StatusMissing || item.SysID != "" || sn.written() != 0 {
		t.Fatalf("unexpected create after restart: %+v", item)
	}
	if _, err = w.s.Decide(w.ctx, w.tenant, i.ID, cert.ID, Decision{Decision: DecideRecreate}); err == nil {
		t.Fatal("an unexplained recreate cleared the hold")
	}
	_, err = w.s.SyncNow(w.ctx, w.tenant, i.ID)
	w.must(err)
	w.run()
	if sn.written() != 0 || len(w.instance(i.ID).pendingCreates) != 1 {
		t.Fatal("a retry authorized a second POST")
	}
	_, err = w.s.Decide(w.ctx, w.tenant, i.ID, cert.ID, Decision{Decision: DecideRecreate, Reason: "verified the CI is absent with the ServiceNow administrator"})
	w.must(err)
	p := projections.New(w.st, projections.WithCanonicalEventSource(w.log), projections.WithEventProjection(NewProjection(w.st)))
	w.must(p.Rebuild(w.ctx, w.log))
	if len(w.instance(i.ID).pendingCreates) != 0 {
		t.Fatal("replay lost the recreate decision")
	}
	w.run()
	if sn.written() != 1 || len(sn.all()) != 1 || len(w.instance(i.ID).pendingCreates) != 0 {
		t.Fatal("explicit recreate did not resolve exactly once")
	}
	if err := pass.create(w.ctx, cert.ID, interrupted); err == nil {
		t.Fatal("a stale delivery authorized a second create")
	}
	_, err = w.s.Disable(w.ctx, w.tenant, i.ID)
	w.must(err)
	another := w.certificate("stopped.example.test", nil)
	if err := pass.create(w.ctx, another.ID, interrupted); err == nil {
		t.Fatal("a stopped activation authorized a new create")
	}
}

func TestCMDBCreateDefiniteRefusalCanRetry(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	w.certificate("refused.example.test", nil)
	i := w.configure(sn, w.settings(sn, "failed"))
	sn.set(func(s *standIn) { s.mayWrite = false })
	w.run()
	if sn.written() != 0 || len(w.instance(i.ID).pendingCreates) != 0 {
		t.Fatal("a definitive denial left a create pending")
	}
	sn.set(func(s *standIn) { s.mayWrite = true })
	_, err := w.s.SyncNow(w.ctx, w.tenant, i.ID)
	w.must(err)
	w.run()
	if sn.written() != 1 || len(sn.all()) != 1 || len(w.instance(i.ID).pendingCreates) != 0 {
		t.Fatal("fixing write access did not create exactly once")
	}
}

// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// A new draft sorting earlier must not make an approved instance disappear
// from the operator's list, the scheduler or a destination collision check.
func TestInstanceAfterFiftyDrafts(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	w.certificate("owned.example.test", nil)
	active := w.configure(sn, w.settings(sn, "west"))
	for n := range 50 {
		settings := Settings{Name: fmt.Sprintf("draft-%02d", n), URL: fmt.Sprintf("https://draft-%02d.example.test", n), Username: "sync", Source: "trstctl"}
		_, err := w.s.Save(w.ctx, w.tenant, uuid.NewString(), SaveRequest{Settings: settings, Credential: Credential("stand-in-pass")}, true, false)
		w.must(err)
	}
	all, err := (Reader{w.st}).Instances(w.ctx, w.tenant, "")
	w.must(err)
	if len(all) != 51 || all[50].ID != active.ID {
		t.Errorf("list has %d entries, want all 51 with the active instance last", len(all))
	}
	w.run()
	if sn.written() != 1 {
		t.Errorf("scheduler delivered %d changes for approved instance, want 1", sn.written())
	}
	_, err = w.s.Save(w.ctx, w.tenant, uuid.NewString(), SaveRequest{Settings: w.settings(sn, "other"), Credential: Credential("stand-in-pass")}, true, true)
	var refused refusal
	if !errors.As(err, &refused) || refused.status != http.StatusConflict {
		t.Errorf("duplicate of the last destination returned %v, want conflict", err)
	}
}

// IDs and names are distinct, but two operators can point independent
// instances at the same remote table. Only one registration may commit.
func TestConcurrentInstanceDestinations(t *testing.T) {
	w := newWorld(t)
	start := make(chan struct{})
	outcomes := make(chan error, 6)
	for n := range cap(outcomes) {
		go func() {
			<-start
			destinations := []string{"https://sync.example.test", "https://SYNC.EXAMPLE.TEST.:443", "https://sync.example.test:443"}
			settings := Settings{Name: fmt.Sprintf("concurrent-%d", n), URL: destinations[n%len(destinations)], Username: "sync", Source: "trstctl"}
			_, err := w.s.Save(w.ctx, w.tenant, uuid.NewString(), SaveRequest{Settings: settings, Credential: Credential("stand-in-pass")}, true, false)
			outcomes <- err
		}()
	}
	close(start)
	saved := 0
	for range cap(outcomes) {
		err := <-outcomes
		var refused refusal
		if err == nil {
			saved++
		} else if !errors.As(err, &refused) || refused.status != http.StatusConflict {
			t.Errorf("unexpected concurrent registration error: %v", err)
		}
	}
	all, err := (Reader{w.st}).Instances(w.ctx, w.tenant, "")
	w.must(err)
	if saved != 1 || len(all) != 1 {
		t.Errorf("%d successful registrations, %d instances for one destination, want 1 of each", saved, len(all))
	}
}

// The first batch becomes inactive while the scheduler runs. A numeric
// offset would now skip the remaining legacy instance. All must stop
// without any outbound work or implied approval, including after restart.
func TestScheduleAllLegacyBatches(t *testing.T) {
	w := newWorld(t)
	for n := range schedulePageSize + 1 {
		id := uuid.NewString()
		settings, err := (Settings{Name: fmt.Sprintf("legacy-%02d", n), URL: fmt.Sprintf("https://legacy-%02d.example.test", n), Username: "sync", Source: "trstctl"}).normalize()
		w.must(err)
		w.must(record(w.ctx, w.st, w.log, w.tenant, EventInstanceSaved, InstanceSaved{InstanceID: id, Settings: settings}))
		w.must(record(w.ctx, w.st, w.log, w.tenant, EventInstanceEnabled, InstanceRef{InstanceID: id, Digest: settings.digest()}))
	}
	before, err := (Reader{w.st}).instances(w.ctx, w.tenant, "", true, "")
	w.must(err)
	if len(before) != schedulePageSize {
		t.Fatalf("first batch has %d entries", len(before))
	}
	w.must(w.s.ScheduleDue(w.ctx))
	w.restart()
	all, err := (Reader{w.st}).Instances(w.ctx, w.tenant, "")
	w.must(err)
	if len(all) != schedulePageSize+1 || len(pendingCMDBPasses(w)) != 0 {
		t.Fatal("lost instances or queued an unapproved write")
	}
	for _, i := range all {
		if i.State != StateOff || i.Previewed {
			t.Errorf("instance %s was not stopped", i.ID)
		}
	}
}

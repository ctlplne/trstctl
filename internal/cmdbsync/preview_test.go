// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/projections"
)

// Older rows can still have a matching digest in place, without a
// timestamp or with the timestamp of a preview before a rollback stop.
func TestStoppedPreviewFromAnOlderBinary(t *testing.T) {
	stop := time.Now().UTC()
	before, after := stop.Add(-time.Second), stop.Add(time.Second)
	i := Instance{State: StateOff, DisabledAt: &stop}
	digest := i.Settings.digest()
	for _, at := range []*time.Time{nil, &before, &stop} {
		if i.matchesPreview(digest, at) {
			t.Fatal("a legacy digest must not satisfy a later stop")
		}
	}
	if !i.matchesPreview(digest, &after) || i.matchesPreview("different", &after) {
		t.Fatal("only a fresh preview of the same settings is valid")
	}
}

// A preview belongs to one period of operation. A stop cancels it even
// when the same operator keeps the address and settings unchanged.
func TestStopRequiresANewPreview(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	i := w.configure(sn, w.settings(sn, "signed-off"))
	stopped, err := w.s.Disable(w.ctx, w.tenant, i.ID)
	w.must(err)
	if stopped.Instance.Previewed {
		t.Error("the stop returned an earlier preview as current")
	}
	p := projections.New(w.st, projections.WithCanonicalEventSource(w.log), projections.WithEventProjection(NewProjection(w.st)))
	check := func(previewed bool) {
		t.Helper()
		current := w.instance(i.ID)
		if current.State != StateOff || current.DisabledAt == nil || current.Previewed != previewed {
			t.Errorf("after stop: state=%s previewed=%t, want off and %t", current.State, current.Previewed, previewed)
		}
		_, _, err := w.s.ReadyToEnable(w.ctx, w.tenant, i.ID)
		if previewed {
			w.must(err)
		} else if err == nil {
			t.Error("can request approval with a stale preview")
		}
	}
	check(false)
	w.restart()
	check(false)
	w.must(p.Rebuild(w.ctx, w.log))
	check(false)
	_, err = w.s.Preview(w.ctx, w.tenant, i.ID)
	w.must(err)
	check(true)
	w.must(p.Rebuild(w.ctx, w.log))
	w.restart()
	check(true)
	if _, err = w.s.Enable(w.ctx, w.tenant, i.ID); err == nil {
		t.Fatal("preview reused a spent approval")
	}
	w.approveWrites(i.ID)
	_, err = w.s.Enable(w.ctx, w.tenant, i.ID)
	w.must(err)
	_, err = w.s.Disable(w.ctx, w.tenant, i.ID)
	w.must(err)
	check(false)
}

// Stop the instance while the remote GET is still being served. The other
// editor must acquire the lock immediately, and the late reply must not
// restore permission to use the earlier preview.
func TestStopDuringPreview(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	first := w.certificate("preview.example.test", nil)
	i := w.configure(sn, w.settings(sn, "network"))
	w.run()
	w.certificate("preview.example.test", &first)
	stopped := make(chan error, 1)
	sn.set(func(s *standIn) {
		s.afterGet = func() {
			stopped <- w.st.WithRecordEditLock(w.ctx, w.tenant, "cmdb-sync:"+i.ID, func(ctx context.Context) error {
				_, err := w.s.Disable(ctx, w.tenant, i.ID)
				return err
			})
		}
	})
	_, err := w.s.Preview(w.ctx, w.tenant, i.ID)
	select {
	case stopErr := <-stopped:
		w.must(stopErr)
	default:
		t.Fatal("preview did not reach the controlled remote read")
	}
	var conflict refusal
	if !errors.As(err, &conflict) || conflict.status != http.StatusConflict {
		t.Errorf("preview spanning a stop should return a conflict, got %v", err)
	}
	p := projections.New(w.st, projections.WithCanonicalEventSource(w.log), projections.WithEventProjection(NewProjection(w.st)))
	w.must(p.Rebuild(w.ctx, w.log))
	w.restart()
	if held := w.instance(i.ID); held.State != StateOff || held.Previewed {
		t.Fatal("a late preview displaced the stop after replay")
	}
	w.run()
	if sn.written() != 1 {
		t.Fatal("pending certificate reached a stopped instance")
	}
}

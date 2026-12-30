// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// A pass may wait for a lookup before updating a CI or creating a
// replacement link. Stopping the instance during that wait must prevent
// the next mutation, even on another worker. A fresh approval may resume.
func TestCMDBStopDuringDelivery(t *testing.T) {
	for _, step := range []string{"lookup", "relation", "verification"} {
		t.Run(step, func(t *testing.T) {
			w := newWorld(t)
			sn := startStandIn(t, "127.0.0.1:0")
			settings := w.settings(sn, "operations")
			if step == "relation" {
				settings.Mode, settings.RelationType = ModeLink, strings.Repeat("d", 32)
			}
			first := w.certificate("stop.example.test", nil)
			i := w.configure(sn, settings)
			w.run()
			second := w.certificate("stop.example.test", &first)
			stopped := make(chan error, 1)
			var atStop int
			sn.set(func(s *standIn) {
				stop := func() {
					atStop = len(s.writes)
					stopped <- w.st.WithRecordEditLock(w.ctx, w.tenant, "cmdb-sync:"+i.ID, func(ctx context.Context) error {
						_, err := w.s.Disable(ctx, w.tenant, i.ID)
						return err
					})
				}
				switch step {
				case "lookup":
					s.afterGet = stop
				case "relation":
					s.beforeDetail = stop
				case "verification":
					s.afterGet = func() { s.afterGet = stop }
				}
			})
			w.run()
			select {
			case err := <-stopped:
				w.must(err)
			default:
				t.Fatal("delivery did not reach the controlled remote read")
			}
			if step == "lookup" && atStop != 1 || step == "verification" && atStop != 2 {
				t.Fatalf("unexpected stop after %d writes", atStop)
			}
			if n := sn.written(); n != atStop {
				t.Errorf("ServiceNow write count increased by %d after disable returned", n-atStop)
			}
			disabled := false
			w.must(w.log.Replay(w.ctx, 0, func(e events.Event) error {
				switch e.Type {
				case EventInstanceDisabled:
					disabled = true
				case EventInstanceState, EventItemRecorded:
					if disabled {
						t.Errorf("stale delivery recorded %s after disable", e.Type)
					}
				}
				return nil
			}))
			if !disabled {
				t.Fatal("stop is missing from event history")
			}
			beforeReplay := sn.written()
			p := projections.New(w.st, projections.WithCanonicalEventSource(w.log), projections.WithEventProjection(NewProjection(w.st)))
			w.must(p.Rebuild(w.ctx, w.log))
			w.restart()
			w.run()
			if w.instance(i.ID).State != StateOff || sn.written() != beforeReplay {
				t.Fatal("a stopped pass was not left dormant after replay")
			}
			_, err := w.s.Preview(w.ctx, w.tenant, i.ID)
			w.must(err)
			w.approveWrites(i.ID)
			_, err = w.s.Enable(w.ctx, w.tenant, i.ID)
			w.must(err)
			w.run()
			if step == "relation" {
				records := sn.all()
				if len(records) != 2 || len(sn.relations) != 1 || sn.relations[0].from != records[1]["sys_id"] || sn.relations[0].to != records[0]["sys_id"] {
					t.Fatal("expected exactly one approved link after restart")
				}
			} else if only(t, sn)["fingerprint"] != second.Fingerprint || sn.written() != 2 {
				t.Fatal("expected exactly one update after restart")
			}
		})
	}
}

// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/eventauth"
)

// authenticatedLog holds count signed events of one tenant, two types in turn.
func authenticatedLog(t *testing.T, count int) (*Log, []string) {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "event-auth.key")
	if err := eventauth.Provision(keyPath); err != nil {
		t.Fatal(err)
	}
	log, err := openFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), EventAuthKeyFile: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	ids := make([]string, count)
	for i := range ids {
		ids[i] = fmt.Sprintf("position-%d", i)
		appendPosition(t, log, ids[i], i)
	}
	return log, ids
}

func appendPosition(t *testing.T, log *Log, id string, i int) {
	t.Helper()
	kind := []string{"owner.created", "owner.updated"}[i%2]
	if _, err := log.Append(t.Context(), Event{ID: id, Type: kind, TenantID: positionTenant, Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
}

const positionTenant = "11111111-1111-4111-8111-111111111111"

// positionReaders are the reads that return a tenant's whole history.
func positionReaders(log *Log) map[string]func(context.Context, func(id string) error) error {
	take := func(visit func(string) error) func(Event) error {
		return func(event Event) error { return visit(event.ID) }
	}
	return map[string]func(context.Context, func(string) error) error{
		"replay": func(ctx context.Context, visit func(string) error) error { return log.Replay(ctx, 1, take(visit)) },
		"types": func(ctx context.Context, visit func(string) error) error {
			head, err := log.LastSequence(ctx)
			if err != nil {
				return err
			}
			return log.ReplayTypesThrough(ctx, 1, head, []string{"owner.created", "owner.updated"}, take(visit))
		},
		"tenant": func(ctx context.Context, visit func(string) error) error {
			head, err := log.LastSequence(ctx)
			if err != nil {
				return err
			}
			return log.ReplayTenantThrough(ctx, positionTenant, 1, head, take(visit))
		},
		"backup": func(ctx context.Context, visit func(string) error) error {
			head, err := log.LastSequence(ctx)
			if err != nil {
				return err
			}
			return log.ExportBackupHistoryThrough(ctx, head, func(record BackupHistoryRecord) error {
				if record.GapThrough != 0 {
					return nil
				}
				return visit(record.Event.ID)
			})
		},
	}
}

// A replay asked the broker six questions about every event, so a restart and a
// failover slowed with the length of the history. It now asks a few per hundred
// events, and still delivers every event once and in order.
func TestReplayProvesPositionsInWindows(t *testing.T) {
	const count = 400
	log, ids := authenticatedLog(t, count)
	for name, read := range positionReaders(log) {
		t.Run(name, func(t *testing.T) {
			// The first read builds the durable indexes, once per event ever.
			if err := read(t.Context(), func(string) error { return nil }); err != nil {
				t.Fatal(err)
			}
			var got []string
			sent := requestsFor(t, log, func() {
				if err := read(t.Context(), func(id string) error { got = append(got, id); return nil }); err != nil {
					t.Fatal(err)
				}
			})
			if !slices.Equal(got, ids) {
				t.Fatalf("delivered %d events out of order or incomplete, want %d", len(got), count)
			}
			// The tenant index answers one entry and one source event at a time.
			limit := uint64(60)
			if name == "tenant" {
				limit += 2 * count
			}
			if sent > limit {
				t.Errorf("reading %d events sent %d broker requests, want at most %d", count, sent, limit)
			}
		})
	}
}

// A valid envelope copied to a later position is refused wherever it stands in
// a window. The events before it are delivered and nothing after it is.
func TestACopiedEventStopsEveryReaderWhereItStands(t *testing.T) {
	for _, before := range []int{1, 2, 5, 22, 90} {
		t.Run(fmt.Sprint(before), func(t *testing.T) {
			log, ids := authenticatedLog(t, before)
			raw, err := log.stream.GetMsg(t.Context(), 1)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := log.js.Publish(t.Context(), raw.Subject, raw.Data, jetstream.WithMsgID("copy")); err != nil {
				t.Fatal(err)
			}
			for name, read := range positionReaders(log) {
				if name == "tenant" {
					continue // its own index refuses the copy before the read starts
				}
				var got []string
				err := read(t.Context(), func(id string) error { got = append(got, id); return nil })
				if !errors.Is(err, ErrEventAuthentication) {
					t.Errorf("%s: err = %v, want the authentication refusal", name, err)
				}
				if !slices.Equal(got, ids) {
					t.Errorf("%s: delivered %d events, want the %d before the copy", name, len(got), before)
				}
			}
		})
	}
}

// A visitor's error ends the read at that event, though more were proven with it.
func TestAReadStopsAtTheVisitorsError(t *testing.T) {
	log, _ := authenticatedLog(t, 60)
	stop := errors.New("enough")
	for name, read := range positionReaders(log) {
		for _, at := range []int{1, 7, 40} {
			seen := 0
			err := read(t.Context(), func(string) error {
				if seen++; seen == at {
					return stop
				}
				return nil
			})
			if !errors.Is(err, stop) || seen != at {
				t.Errorf("%s: stopped after %d events with %v, want %d", name, seen, err, at)
			}
		}
	}
}

// A broker that answers for one subject at a time gives the same result.
func TestPositionsWithoutABatchedIndexRead(t *testing.T) {
	log, ids := authenticatedLog(t, 30)
	state, err := log.schedulerSafetySnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	log.idIndexMu.Lock()
	index, epoch, err := log.eventIDIndexFor(t.Context(), state)
	log.idIndexMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	if err := log.Replay(t.Context(), 1, func(event Event) error { events = append(events, event); return nil }); err != nil {
		t.Fatal(err)
	}
	batched, err := log.readEventIDEntries(t.Context(), index, epoch, append(events, Event{ID: "absent", Sequence: 99}))
	if err != nil {
		t.Fatal(err)
	}
	single := map[string]eventIDIndexEntry{}
	for _, event := range events {
		entry, err := log.readEventIDEntries(t.Context(), index, epoch, []Event{event})
		if err != nil {
			t.Fatal(err)
		}
		single[event.ID] = entry[event.ID]
	}
	if len(batched) != len(ids) || len(single) != len(ids) {
		t.Fatalf("batched read found %d entries and single reads %d, want %d", len(batched), len(single), len(ids))
	}
	for id, entry := range single {
		if got := batched[id]; got.Sequence != entry.Sequence || got.Digest != entry.Digest {
			t.Errorf("%s: batched %+v, single %+v", id, got, entry)
		}
	}
}

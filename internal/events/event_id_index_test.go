// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/config"
)

func TestEventIDIndexColdReplayAndDeletionUseExactGeneration(t *testing.T) {
	ctx := t.Context()
	cfg := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}
	log, err := openFixture(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	first, err := log.Append(ctx, Event{ID: "indexed-first", Type: "test.index", TenantID: "tenant-a", Data: []byte(`{"one":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	second, err := log.Append(ctx, Event{ID: "indexed-second", Type: "test.index", TenantID: "tenant-a", Data: []byte(`{"two":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	if got, found, err := log.EventByID(ctx, first.ID); err != nil || !found || got.Sequence != first.Sequence {
		t.Fatalf("first indexed lookup = %+v, %t, %v", got, found, err)
	}
	before, err := log.schedulerSafetySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openFixture(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("close reopened log: %v", err)
		}
	}()
	index, epoch, err := reopened.eventIDIndexFor(ctx, before)
	if err != nil {
		t.Fatal(err)
	}
	if covered, _, err := readEventIDCursor(ctx, index, epoch, nil); err != nil || covered != second.Sequence {
		t.Fatalf("cold cursor = %d, %v, want %d", covered, err, second.Sequence)
	}
	if err := reopened.nc.Flush(); err != nil {
		t.Fatal(err)
	}
	messages := reopened.nc.Stats().InMsgs
	if got, found, err := reopened.EventByID(ctx, second.ID); err != nil || !found || got.Sequence != second.Sequence {
		t.Fatalf("cold indexed lookup = %+v, %t, %v", got, found, err)
	}
	if replies := reopened.nc.Stats().InMsgs - messages; replies > 32 {
		t.Fatalf("cold indexed lookup used %d broker responses, want a bounded exact read", replies)
	}
	const otherSourceIndex = eventIDIndexPrefix + "OTHER"
	if _, err := reopened.js.CreateStream(ctx, jetstream.StreamConfig{
		Name: otherSourceIndex, Subjects: []string{eventIDIndexSubject + ".OTHER.>"},
		Storage: jetstream.FileStorage, Replicas: 1,
		Metadata: map[string]string{"trstctl.source_name": "OTHER_SOURCE", "trstctl.source_epoch": "OTHER"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Delete(ctx, first.Sequence); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.js.Stream(ctx, otherSourceIndex); err != nil {
		t.Fatalf("unrelated source index was removed: %v", err)
	}
	after, err := reopened.schedulerSafetySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if eventIDSourceEpoch(before) == eventIDSourceEpoch(after) {
		t.Fatal("deletion reused the old source identity index")
	}
	if _, err := reopened.js.Stream(ctx, eventIDIndexPrefix+eventIDSourceEpoch(before)); !errors.Is(err, jetstream.ErrStreamNotFound) {
		t.Fatalf("deleted generation left its identity projection behind: %v", err)
	}
	if got, found, err := reopened.EventByID(ctx, first.ID); err != nil || found || got.ID != "" {
		t.Fatalf("deleted identity survived generation change: %+v, %t, %v", got, found, err)
	}
	if got, found, err := reopened.EventByID(ctx, second.ID); err != nil || !found || got.Sequence != second.Sequence {
		t.Fatalf("retained identity after deletion = %+v, %t, %v", got, found, err)
	}
}

func TestEventIDIndexCrashBetweenEntryAndCursorReplaysWithoutConflict(t *testing.T) {
	ctx := t.Context()
	cfg := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}
	log, err := openFixture(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if _, err := log.Append(ctx, Event{ID: fmt.Sprintf("crash-index-%d", i), Type: "test.index-crash", TenantID: "tenant-a", Data: []byte(`{"safe":true}`)}); err != nil {
			t.Fatal(err)
		}
	}
	_, source, _, err := log.resolveReplayStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	state, err := log.schedulerSafetySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	index, epoch, err := log.eventIDIndexFor(ctx, state)
	if err != nil {
		t.Fatal(err)
	}
	first, err := source.GetMsg(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := log.publishEventID(index, epoch, first)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.settleEventID(ctx, source, index, epoch, entry); err != nil {
		t.Fatal(err)
	}
	if covered, _, err := readEventIDCursor(ctx, index, epoch, nil); err != nil || covered != 0 {
		t.Fatalf("pre-crash cursor = %d, %v, want zero", covered, err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openFixture(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("close recovered log: %v", err)
		}
	}()
	for i := 1; i <= 2; i++ {
		id := fmt.Sprintf("crash-index-%d", i)
		if got, found, err := reopened.EventByID(ctx, id); err != nil || !found || got.Sequence != uint64(i) { // #nosec G115 -- the fixture index is bounded to one or two.
			t.Fatalf("recovered %s = %+v, %t, %v", id, got, found, err)
		}
	}
	index, epoch, err = reopened.eventIDIndexFor(ctx, state)
	if err != nil {
		t.Fatal(err)
	}
	if covered, _, err := readEventIDCursor(ctx, index, epoch, nil); err != nil || covered != 2 {
		t.Fatalf("recovered cursor = %d, %v, want 2", covered, err)
	}
}

func TestEventIDIndexLargeLagFailsClosedAndAdvancesByBoundedPages(t *testing.T) {
	ctx := t.Context()
	log := openBackupHistoryTestLog(t)
	const count = 1030
	for i := 0; i < count; i++ {
		if _, err := log.Append(ctx, Event{ID: fmt.Sprintf("lag-%d", i), Type: "test.index-lag", TenantID: "tenant-a", Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if got, found, err := log.EventByID(ctx, "lag-0"); !errors.Is(err, ErrEventIDIndexBehind) || found || got.ID != "" {
		t.Fatalf("lagged lookup = %+v, %t, %v; want bounded retry", got, found, err)
	}
	state, err := log.schedulerSafetySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	index, epoch, err := log.eventIDIndexFor(ctx, state)
	if err != nil {
		t.Fatal(err)
	}
	if covered, _, err := readEventIDCursor(ctx, index, epoch, nil); err != nil || covered != eventIDIndexReadLimit {
		t.Fatalf("bounded cursor = %d, %v, want %d", covered, err, eventIDIndexReadLimit)
	}
	if got, found, err := log.EventByID(ctx, "lag-0"); err != nil || !found || got.Sequence != 1 {
		t.Fatalf("resumed bounded lookup = %+v, %t, %v", got, found, err)
	}
}

func TestEventIDIndexDetectsCrossTenantIdentityConflict(t *testing.T) {
	ctx := t.Context()
	log := openBackupHistoryTestLog(t)
	first := Event{ID: "cross-tenant-index-id", Type: "test.identity", TenantID: "tenant-a", Time: time.Now().UTC(), Data: []byte(`{"safe":true}`)}
	if _, err := log.Append(ctx, first); err != nil {
		t.Fatal(err)
	}
	other := storedEvent{ID: first.ID, Type: first.Type, TenantID: "tenant-b", Time: first.Time, SchemaVersion: DefaultSchemaVersion, Data: first.Data}
	raw, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.js.Publish(ctx, "events.tenant-b.test.identity", raw); err != nil {
		t.Fatal(err)
	}
	got, found, err := log.EventByID(ctx, first.ID)
	if !found || got.TenantID != first.TenantID || !errors.Is(err, ErrConflictingEventIdentity) {
		t.Fatalf("cross-tenant collision = %+v, %t, %v", got, found, err)
	}
}

func TestEventIDIndexRefusesRetentionCapInsteadOfRepairingIt(t *testing.T) {
	ctx := t.Context()
	log := openBackupHistoryTestLog(t)
	if _, err := log.Append(ctx, Event{ID: "retention-index", Type: "test.index", TenantID: "tenant-a"}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := log.EventByID(ctx, "retention-index"); err != nil || !found {
		t.Fatalf("build index: found=%t err=%v", found, err)
	}
	state, err := log.schedulerSafetySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	index, _, err := log.eventIDIndexFor(ctx, state)
	if err != nil {
		t.Fatal(err)
	}
	config := index.CachedInfo().Config
	config.MaxMsgs = 1 // Would evict an ID while preserving a complete cursor.
	if _, err := log.js.UpdateStream(ctx, config); err != nil {
		t.Fatal(err)
	}
	if got, found, err := log.EventByID(ctx, "retention-index"); err == nil || found || got.ID != "" {
		t.Fatalf("retention-capped index returned a result: %+v, %t, %v", got, found, err)
	}
}

// A lookup pins the stream head, then takes the index lock. A concurrent
// lookup holding a newer head can index past the pinned one in between; the
// first lookup then pins again instead of failing (CI 41533216865:
// "identity projection cursor exceeds pinned source head" refused a
// concurrent dynamic-secret issuer).
func TestEventIDLookupPinsAgainWhenAnotherIndexedPastItsHead(t *testing.T) {
	ctx := t.Context()
	log, err := openFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	first, err := log.Append(ctx, Event{ID: "pinned-first", Type: "test.index", TenantID: "tenant-a", Data: []byte(`{"one":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	var raced atomic.Bool
	var later Event
	log.eventIDLookupPinnedTestHook = func() {
		// Once (the hook is not re-entered by the lookup it makes): another
		// caller appends and looks up its own event, indexing through a head
		// newer than the one this lookup pinned.
		if !raced.CompareAndSwap(false, true) {
			return
		}
		var appendErr error
		if later, appendErr = log.Append(ctx, Event{ID: "pinned-later", Type: "test.index", TenantID: "tenant-a", Data: []byte(`{"two":true}`)}); appendErr != nil {
			t.Error(appendErr)
			return
		}
		if _, found, lookupErr := log.EventByID(ctx, later.ID); lookupErr != nil || !found {
			t.Errorf("the concurrent lookup: found=%t err=%v", found, lookupErr)
		}
	}
	got, found, err := log.EventByID(ctx, first.ID)
	if err != nil || !found || got.Sequence != first.Sequence {
		t.Fatalf("the lookup whose head fell behind the index = %+v, %t, %v", got, found, err)
	}
	if got, found, err := log.EventByID(ctx, later.ID); err != nil || !found || got.Sequence != later.Sequence {
		t.Fatalf("the later event = %+v, %t, %v", got, found, err)
	}
}

func TestEventIDLookupRefusesRetentionChangeAfterPin(t *testing.T) {
	ctx := t.Context()
	log := openBackupHistoryTestLog(t)
	for _, id := range []string{"first", "retained"} {
		if _, err := log.Append(ctx, Event{ID: id, Type: "test.index", TenantID: "tenant-a"}); err != nil {
			t.Fatal(err)
		}
	}
	_, source, err := log.resolveActiveStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The broker trims the prefix after we pin it. The head and the event
	// being looked up survive, but the source's retention epoch has changed.
	log.eventIDLookupPinnedTestHook = func() {
		if err := source.DeleteMsg(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	if got, found, err := log.EventByID(ctx, "retained"); !errors.Is(err, ErrGenerationChanged) || found || got.ID != "" {
		t.Fatalf("lookup across retention change = %+v, %t, %v", got, found, err)
	}
	log.eventIDLookupPinnedTestHook = nil
	if got, found, err := log.EventByID(ctx, "retained"); err != nil || !found || got.Sequence != 2 {
		t.Fatalf("lookup on the new prefix = %+v, %t, %v", got, found, err)
	}
}

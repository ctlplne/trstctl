// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/schedulerhistory"
)

const (
	viewTenantA = "11111111-1111-1111-1111-111111111111"
	viewTenantB = "22222222-2222-2222-2222-222222222222"
)

var viewTypes = []string{"tenant.registered", "tenant.offboarded"}

func memoryMetadata(t *testing.T, log *Log, tenantID string, types ...string) []EnvelopeMetadata {
	t.Helper()
	var found []EnvelopeMetadata
	if err := log.ReplayTenantMetadataTypes(t.Context(), tenantID, types, func(_ context.Context, meta EnvelopeMetadata) error {
		found = append(found, meta)
		return nil
	}); err != nil {
		t.Fatalf("read %s from memory: %v", tenantID, err)
	}
	return found
}

func indexedMetadata(t *testing.T, log *Log, tenantID string, types ...string) []EnvelopeMetadata {
	t.Helper()
	head, err := log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var found []EnvelopeMetadata
	if err := log.ReplayTenantMetadataTypesThrough(t.Context(), tenantID, 1, head, types, func(meta EnvelopeMetadata) error {
		found = append(found, meta)
		return nil
	}); err != nil {
		t.Fatalf("read %s through the index: %v", tenantID, err)
	}
	return found
}

func brokerMessages(log *Log, do func()) uint64 {
	before := log.nc.Stats().OutMsgs
	do()
	return log.nc.Stats().OutMsgs - before
}

// Every append reads its tenant's control history first. That read cost some
// twenty broker requests however short the history was; once this process has
// read it, one request learns the head, one fetches what was appended since, and
// one proves the history was only appended to.
func TestTenantControlHistoryIsReadFromMemoryOnceKnown(t *testing.T) {
	log, err := openFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	add := func(id, tenant, kind string) Event {
		t.Helper()
		event, err := log.Append(t.Context(), Event{ID: id, TenantID: tenant, Type: kind, Data: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		return event
	}
	registered := add("a-registered", viewTenantA, "tenant.registered")
	add("b-registered", viewTenantB, "tenant.registered")
	if got := memoryMetadata(t, log, viewTenantA, viewTypes...); len(got) != 1 || got[0].ID != registered.ID {
		t.Fatalf("first read = %+v, want the registration alone", got)
	}
	for i := range 40 {
		add(fmt.Sprintf("noise-%d", i), viewTenantB, "owner.created")
	}
	offboarded := add("a-offboarded", viewTenantA, "tenant.offboarded")

	var got []EnvelopeMetadata
	if sent := brokerMessages(log, func() { got = memoryMetadata(t, log, viewTenantA, viewTypes...) }); sent > 4 {
		t.Errorf("reading 41 new events and answering took %d broker messages, want at most 4", sent)
	}
	if len(got) != 2 || got[1].ID != offboarded.ID || got[1].Sequence != offboarded.Sequence {
		t.Fatalf("history after the offboard = %+v", got)
	}
	if sent := brokerMessages(log, func() { got = memoryMetadata(t, log, viewTenantA, viewTypes...) }); sent > 3 {
		t.Errorf("reading an unchanged history took %d broker messages, want at most 3", sent)
	}
	if !reflect.DeepEqual(got, indexedMetadata(t, log, viewTenantA, viewTypes...)) {
		t.Error("memory and the index disagree")
	}
}

// The answer from memory is the one the durable index gives, after any mix of
// appends, a privacy rewrite of the history and a pruned prefix, for every tenant
// and for overlapping sets of types.
func TestTenantMetadataFromMemoryMatchesTheIndex(t *testing.T) {
	const erasable = "fixture.opaque.rewrite"
	log, err := openRewriteLog(t, config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	kinds := []string{"tenant.registered", "tenant.offboarded", "owner.created", erasable}
	sets := [][]string{viewTypes, {"owner.created"}, {erasable, "tenant.registered"}}
	tenants := []string{viewTenantA, viewTenantB}
	random := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- a fixed sequence of fixture events, not a secret
	appendSome := func(n int) {
		t.Helper()
		for range n {
			kind := kinds[random.IntN(len(kinds))]
			if _, err := log.Append(t.Context(), Event{ID: fmt.Sprintf("event-%d", random.Uint64()), TenantID: tenants[random.IntN(len(tenants))],
				Type: kind, Data: []byte(`{"opaque":"deployment-ciphertext"}`)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	same := func(when string) {
		t.Helper()
		for _, tenant := range tenants {
			for _, types := range sets {
				memory, index := memoryMetadata(t, log, tenant, types...), indexedMetadata(t, log, tenant, types...)
				if !slices.EqualFunc(memory, index, func(a, b EnvelopeMetadata) bool {
					return a.Time.Equal(b.Time) && a.ID == b.ID && a.Sequence == b.Sequence && a.Type == b.Type
				}) {
					t.Fatalf("%s: tenant %s types %v\nmemory %+v\nindex  %+v", when, tenant[:4], types, memory, index)
				}
			}
		}
	}
	for round := range 12 {
		appendSome(random.IntN(9))
		same(fmt.Sprintf("round %d", round))
	}
	if _, err := log.RewriteTenantData(t.Context(), viewTenantA, func(_ string, _ int, data []byte) ([]byte, bool, error) {
		return bytes.ReplaceAll(data, []byte("deployment"), []byte("tenant")), true, nil
	}, rewriteProofOptions(t)...); err != nil {
		t.Fatal(err)
	}
	same("after a rewrite")
	appendSome(5)
	same("after appending to the new generation")
	head, err := log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var boundary uint64
	if err := log.ReplayTenantThrough(t.Context(), viewTenantA, 1, head, func(event Event) error { boundary = event.Sequence; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := log.PruneTenantThroughCheckpoint(t.Context(), viewTenantA, boundary, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	same("after pruning tenant A")
	appendSome(5)
	same("after appending past the pruned prefix")
}

// Concurrent appends and reads never miss an event that was appended before the
// read began, and the views end complete.
func TestTenantMetadataFromMemoryUnderConcurrentAppends(t *testing.T) {
	log, err := openFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const writers, each = 6, 15
	var group sync.WaitGroup
	for writer := range writers {
		tenant := fmt.Sprintf("33333333-3333-3333-3333-%012d", writer%3)
		group.Go(func() {
			for i := range each {
				event, err := log.Append(t.Context(), Event{ID: fmt.Sprintf("w%d-%d", writer, i), TenantID: tenant, Type: "tenant.registered", Data: []byte(`{}`)})
				if err != nil {
					t.Error(err)
					return
				}
				seen, last := false, uint64(0)
				if err := log.ReplayTenantMetadataTypes(t.Context(), tenant, viewTypes, func(_ context.Context, meta EnvelopeMetadata) error {
					if meta.Sequence <= last {
						return errors.New("out of order")
					}
					last = meta.Sequence
					seen = seen || meta.ID == event.ID
					return nil
				}); err != nil || !seen {
					t.Errorf("own event %s seen=%t err=%v", event.ID, seen, err)
					return
				}
			}
		})
	}
	group.Wait()
	for i := range 3 {
		tenant := fmt.Sprintf("33333333-3333-3333-3333-%012d", i)
		if got := memoryMetadata(t, log, tenant, viewTypes...); len(got) != writers/3*each {
			t.Errorf("tenant %d has %d events in memory, want %d", i, len(got), writers/3*each)
		}
	}
}

// A read never answers past an unsafe legacy scheduler event, whether the event
// arrived before the first read or in the tail a later read catches up.
func TestTenantMetadataFromMemoryStopsAtUnsafeSchedulerHistory(t *testing.T) {
	log, err := openFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.Append(t.Context(), Event{ID: "registered", TenantID: viewTenantA, Type: "tenant.registered", Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	log.rejectLegacySchedulerRuns.Store(true)
	memoryMetadata(t, log, viewTenantA, viewTypes...)
	_, stream, err := log.resolveActiveStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := stream.GetMsg(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	// Append refuses such an event, so place it as an older release left it.
	unsafe, err := log.marshalStored(storedEvent{ID: "legacy", Type: schedulerhistory.EventType, TenantID: viewTenantA, SchemaVersion: schedulerhistory.LegacySchemaVersion,
		Data: []byte(`{"error":"detail"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if bad, err := schedulerhistory.RequiresSanitation(schedulerhistory.EventType, schedulerhistory.LegacySchemaVersion, []byte(`{"error":"detail"}`)); err == nil && !bad {
		t.Fatal("the fixture event is not one the safety rule refuses")
	}
	if _, err := log.js.Publish(t.Context(), raw.Subject, unsafe, jetstream.WithMsgID("legacy")); err != nil {
		t.Fatal(err)
	}
	for attempt := range 2 {
		visits := 0
		err := log.ReplayTenantMetadataTypes(t.Context(), viewTenantA, viewTypes, func(context.Context, EnvelopeMetadata) error { visits++; return nil })
		if !errors.Is(err, schedulerhistory.ErrSanitationRequired) || visits != 0 {
			t.Fatalf("attempt %d: read past unsafe history: visits=%d err=%v", attempt, visits, err)
		}
	}
}

// Memory is bounded: a long history is read through the index each time, and the
// views used longest ago make room for new ones.
func TestTenantMetadataViewsAreBounded(t *testing.T) {
	var v metadataViews
	v.startAt(schedulerSafetyState{})
	view := func(tenant string, events int) *metadataView {
		v.clock++
		return &metadataView{tenantID: tenant, typesKey: "k", types: map[string]bool{"k": true}, events: make([]EnvelopeMetadata, events), used: v.clock}
	}
	v.remember(view("long", maxMetadataViewEvents+1))
	if v.views != 0 || v.held != 0 {
		t.Fatalf("a history of %d events was kept: %d views, %d held", maxMetadataViewEvents+1, v.views, v.held)
	}
	for i := range maxMetadataViews + 1 {
		v.remember(view(fmt.Sprint(i), 1))
	}
	if v.views > maxMetadataViews || v.tenants["0"] != nil || v.tenants[fmt.Sprint(maxMetadataViews)] == nil {
		t.Fatalf("%d views, oldest kept %t, newest kept %t", v.views, v.tenants["0"] != nil, v.tenants[fmt.Sprint(maxMetadataViews)] != nil)
	}
	for i := range 200 {
		v.remember(view(fmt.Sprintf("wide-%d", i), maxMetadataViewEvents))
	}
	held := 0
	for _, tenant := range v.tenants {
		for _, kept := range tenant {
			held += len(kept.events)
		}
	}
	if v.held != held || held > maxMetadataHeld {
		t.Fatalf("counted %d envelopes, hold %d, limit %d", v.held, held, maxMetadataHeld)
	}
}

// Two reads can pin different heads. The one with the older head used to find
// the checked prefix "ahead" of it and check all of history again from the first
// event, under the lock every other read needs.
func TestAnOlderHeadDoesNotRecheckTheWholeHistory(t *testing.T) {
	log, err := openFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	add := func(i int) {
		t.Helper()
		if _, err := log.Append(t.Context(), Event{ID: fmt.Sprintf("e%d", i), TenantID: viewTenantA, Type: "owner.created", Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		add(i)
	}
	_, stream, head, err := log.resolveReplayStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	older, err := schedulerSafetyForResolvedStream(stream.CachedInfo().Config.Name, stream)
	if err != nil {
		t.Fatal(err)
	}
	add(5)
	if err := log.preflightSchedulerPrefix(t.Context(), stream, head); err != nil {
		t.Fatal(err)
	}
	if sent := brokerMessages(log, func() {
		if err := log.preflightPinnedSchedulerPrefix(t.Context(), stream, head, older); err != nil {
			t.Fatal(err)
		}
	}); sent != 0 {
		t.Fatalf("a prefix another reader had already checked was read again: %d broker messages", sent)
	}
}

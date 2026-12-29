// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/schedulerhistory"
)

// Every append first reads its tenant's control history (registration, privacy
// requests, offboarding) to learn which key lifetime the event belongs to.
// Through the tenant index that is some twenty broker requests, however short
// the history: milliseconds beside an embedded broker, and one network round
// trip each beside an external one.
//
// metadataViews keeps what those reads found, as envelope metadata only, for
// each tenant and set of event types, through one source position. It then
// reads the source's tail once for all of them. A retained event never changes,
// so a view stays right for as long as the stream has only been appended to
// (appendOnlySince, the rule the scheduler-safety prefix already relies on).
// Any other change of the stream, such as a history cutover or a pruned prefix,
// empties every view, and the next read goes through the index again.
type metadataViews struct {
	mu    sync.Mutex
	ready bool
	// state is the broker state the views are complete for: every retained event
	// through its last sequence was offered to every view.
	state   schedulerSafetyState
	tenants map[string]map[string]*metadataView // tenant, then its sorted event types
	views   int
	held    int    // envelopes in all views
	clock   uint64 // orders views by last use
}

type metadataView struct {
	tenantID, typesKey string
	types              map[string]bool
	events             []EnvelopeMetadata
	used               uint64
}

const (
	// maxMetadataViewEvents bounds one tenant's view. A longer control history is
	// read through the index each time, as every history was before.
	maxMetadataViewEvents = 256
	// maxMetadataViews and maxMetadataHeld bound the process; the views used
	// longest ago go first.
	maxMetadataViews = 4096
	maxMetadataHeld  = 1 << 15
	// maxMetadataTail bounds the events one read catches up. After a longer gap
	// the views start over.
	maxMetadataTail = 1024
)

// reset forgets every view. mu is held.
func (v *metadataViews) reset() {
	v.ready, v.tenants, v.views, v.held = false, nil, 0, 0
}

// startAt makes the views, still empty, complete for state. mu is held.
func (v *metadataViews) startAt(state schedulerSafetyState) {
	v.reset()
	v.ready, v.state = true, state
}

// remember adds a view, or replaces it. mu is held.
func (v *metadataViews) remember(view *metadataView) {
	v.forget(view.tenantID, view.typesKey)
	if len(view.events) > maxMetadataViewEvents {
		return
	}
	if v.views >= maxMetadataViews || v.held+len(view.events) > maxMetadataHeld {
		v.shrink()
	}
	if v.tenants == nil {
		v.tenants = make(map[string]map[string]*metadataView)
	}
	if v.tenants[view.tenantID] == nil {
		v.tenants[view.tenantID] = make(map[string]*metadataView)
	}
	v.tenants[view.tenantID][view.typesKey] = view
	v.views++
	v.held += len(view.events)
}

func (v *metadataViews) forget(tenantID, typesKey string) {
	old := v.tenants[tenantID][typesKey]
	if old == nil {
		return
	}
	delete(v.tenants[tenantID], typesKey)
	if len(v.tenants[tenantID]) == 0 {
		delete(v.tenants, tenantID)
	}
	v.views--
	v.held -= len(old.events)
}

// shrink drops the half of the views used longest ago.
func (v *metadataViews) shrink() {
	all := make([]*metadataView, 0, v.views)
	for _, tenant := range v.tenants {
		for _, view := range tenant {
			all = append(all, view)
		}
	}
	slices.SortFunc(all, func(a, b *metadataView) int { return cmp.Compare(a.used, b.used) })
	for _, view := range all[:(len(all)+1)/2] {
		v.forget(view.tenantID, view.typesKey)
	}
}

// ReplayTenantMetadataTypes visits the source identity of every event of these
// types that the tenant's retained history holds when it is called, in source
// order, as ReplayTenantMetadataTypesThrough does for a caller's own cut. It
// answers from memory once this process has read that history. Callers must keep
// results private until it succeeds, including its final check that the history
// was only appended to meanwhile.
func (l *Log) ReplayTenantMetadataTypes(ctx context.Context, tenantID string, types []string,
	visit func(context.Context, EnvelopeMetadata) error) error {
	if l == nil || tenantID == "" || visit == nil {
		return errors.New("events: metadata replay requires bounded tenant/type scope")
	}
	selected, err := indexedReplayTypes(types)
	if err != nil {
		return err
	}
	tenantID = normalizedTenantScope(tenantID)
	return l.withHistoryRead(ctx, func(readCtx context.Context) error {
		position, fenced := l.fencedPosition(readCtx)
		source, state, head := position.source, position.state, position.sequence
		if !fenced {
			name, active, last, err := l.resolveReplayStream(readCtx)
			if err != nil {
				return err
			}
			// The head and the retention state are one broker reply.
			if state, err = schedulerSafetyForResolvedStream(name, active); err != nil {
				return err
			}
			source, head = active, last
		}
		found, err := l.tenantMetadata(readCtx, source, state, tenantID, selected)
		if err != nil {
			return err
		}
		if l.rejectLegacySchedulerRuns.Load() {
			if err := l.preflightPinnedSchedulerPrefix(readCtx, source, head, state); err != nil {
				return err
			}
		}
		for _, meta := range found {
			if meta.Sequence > head {
				break
			}
			if err := visit(readCtx, meta); err != nil {
				return err
			}
		}
		if fenced {
			return nil // the broker compares the position with the head when it takes the event
		}
		after, err := l.schedulerSafetySnapshot(readCtx)
		if err != nil {
			return err
		}
		if !appendOnlySince(state, after) || eventIDSourceEpoch(after) != eventIDSourceEpoch(state) {
			return ErrGenerationChanged
		}
		return nil
	})
}

// tenantMetadata returns one tenant's events of the selected types through at
// least the head of state.
func (l *Log) tenantMetadata(ctx context.Context, source jetstream.Stream, state schedulerSafetyState,
	tenantID string, selected map[string]bool) ([]EnvelopeMetadata, error) {
	types := make([]string, 0, len(selected))
	for kind := range selected {
		types = append(types, kind)
	}
	slices.Sort(types)
	typesKey := strings.Join(types, " ")

	v := &l.metadata
	v.mu.Lock()
	if err := l.advanceMetadataViews(ctx, source, state); err != nil {
		v.mu.Unlock()
		return nil, err
	}
	if view := v.tenants[tenantID][typesKey]; view != nil {
		v.clock++
		view.used = v.clock
		found := slices.Clone(view.events)
		v.mu.Unlock()
		return found, nil
	}
	base := v.state
	v.mu.Unlock()

	// First read of this history: the index verifies each event against the
	// digest recorded for it. Other tenants do not wait for it.
	var found []EnvelopeMetadata
	if err := l.replayTenantIndexedTypes(ctx, tenantID, 1, base.LastSequence, types, false, func(event Event) error {
		found = append(found, envelopeMetadata(event))
		return nil
	}); err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(found) > maxMetadataViewEvents || !v.ready || !appendOnlySince(base, v.state) ||
		v.state.LastSequence-base.LastSequence > maxMetadataTail {
		return found, nil
	}
	v.clock++
	view := &metadataView{tenantID: tenantID, typesKey: typesKey, types: selected, events: slices.Clone(found), used: v.clock}
	// The other views may have moved on meanwhile; bring this one level.
	if err := l.readMetadataTail(ctx, source, base.LastSequence+1, v.state.LastSequence, func(meta EnvelopeMetadata) {
		if meta.TenantID == tenantID && selected[meta.Type] {
			view.events = append(view.events, meta)
		}
	}, func(tenant, kind string) bool { return tenant == tenantID && selected[kind] }); err != nil {
		return nil, err
	}
	v.remember(view)
	return found, nil
}

// advanceMetadataViews makes the views complete for at least state. l.metadata.mu
// is held, so one reader fetches a new tail and the others find it read.
func (l *Log) advanceMetadataViews(ctx context.Context, source jetstream.Stream, state schedulerSafetyState) error {
	v := &l.metadata
	if v.ready && appendOnlySince(state, v.state) {
		return nil // another read already reached this head
	}
	if !v.ready || v.views == 0 || !appendOnlySince(v.state, state) ||
		state.LastSequence-v.state.LastSequence > maxMetadataTail {
		v.startAt(state)
		return nil
	}
	from := v.state.LastSequence + 1
	var grown []*metadataView
	err := l.readMetadataTail(ctx, source, from, state.LastSequence, func(meta EnvelopeMetadata) {
		for _, view := range v.tenants[meta.TenantID] {
			if view.types[meta.Type] {
				view.events = append(view.events, meta)
				v.held++
				if len(view.events) > maxMetadataViewEvents {
					grown = append(grown, view)
				}
			}
		}
	}, func(tenant, kind string) bool {
		for _, view := range v.tenants[tenant] {
			if view.types[kind] {
				return true
			}
		}
		return false
	})
	if err != nil {
		v.reset() // some views may hold part of the tail
		return err
	}
	for _, view := range grown {
		v.forget(view.tenantID, view.typesKey)
	}
	if v.held > maxMetadataHeld {
		v.shrink()
	}
	v.state = state
	l.schedulerPrefixInspected(from, state)
	return nil
}

// readMetadataTail reads the source events from..through once. Every event gets
// the scheduler-safety inspection a replay owes it; a wanted one must also be the
// authenticated event at its position before offer sees it.
func (l *Log) readMetadataTail(ctx context.Context, source jetstream.Stream, from, through uint64,
	offer func(EnvelopeMetadata), wanted func(tenantID, kind string) bool) error {
	if from > through {
		return nil
	}
	inspect := l.rejectLegacySchedulerRuns.Load()
	next := from
	positioned := l.positioned(func(event Event) error {
		offer(envelopeMetadata(event))
		return nil
	})
	err := positioned.finish(ctx, readRetainedEventsThrough(ctx, source, from, through, func(event Event) error {
		if event.Sequence != next {
			return ErrGenerationChanged // the pinned state has no hole here
		}
		next++
		if inspect {
			unsafe, err := schedulerhistory.RequiresSanitation(event.Type, event.SchemaVersion, event.Data)
			if err != nil || unsafe {
				return schedulerhistory.ErrSanitationRequired
			}
		}
		meta := envelopeMetadata(event)
		if !wanted(meta.TenantID, meta.Type) {
			return nil
		}
		return positioned.add(ctx, event)
	}, l.decodeStored))
	if err != nil {
		return err
	}
	if next != through+1 {
		return ErrGenerationChanged
	}
	return nil
}

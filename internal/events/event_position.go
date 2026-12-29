// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/nats-io/nats.go/jetstream"
)

// verifyAuthenticatedPosition rejects a valid old envelope republished at a
// later sequence. The durable first-ID index is built in source order before
// trusting a read; a read-only federation source uses the producer's index.
func (l *Log) verifyAuthenticatedPosition(ctx context.Context, event Event) error {
	return l.verifyAuthenticatedPositions(ctx, []Event{event})
}

// verifyAuthenticatedPositions is verifyAuthenticatedPosition for events that a
// reader took from the source in order. It checks them all against one state of
// the source and of its index, and refuses them all if one does not hold.
func (l *Log) verifyAuthenticatedPositions(ctx context.Context, events []Event) error {
	if l.eventAuth == nil || len(events) == 0 {
		return nil
	}
	for _, event := range events {
		if event.ID == "" || event.Sequence == 0 {
			return ErrEventAuthentication
		}
	}
	last := events[len(events)-1].Sequence
	l.idIndexMu.Lock()
	defer l.idIndexMu.Unlock()
	name, source, err := l.resolveActiveStream(ctx)
	if err != nil {
		return err
	}
	state, err := schedulerSafetyForResolvedStream(name, source)
	if err != nil {
		return err
	}
	if last > state.LastSequence {
		return ErrGenerationChanged
	}
	var index jetstream.Stream
	var epoch string
	if l.desiredReplicas == 0 {
		epoch = l.eventIDIndexEpoch(state)
		index, err = l.js.Stream(ctx, eventIDIndexPrefix+epoch)
		if errors.Is(err, jetstream.ErrStreamNotFound) {
			return ErrEventIDIndexBehind
		}
	} else {
		index, epoch, err = l.eventIDIndexFor(ctx, state)
	}
	if err != nil {
		return err
	}
	covered, cursorSequence, err := readEventIDCursor(ctx, index, epoch, l.eventAuth)
	if err != nil {
		return err
	}
	if covered < last && l.desiredReplicas != 0 {
		if covered, _, err = l.indexEventIDsFrom(ctx, source, index, epoch, state, covered, cursorSequence, last); err != nil {
			return err
		}
	}
	if covered < last {
		return fmt.Errorf("%w: first-ID index covers %d of %d", ErrEventIDIndexBehind, covered, last)
	}
	entries, err := l.readEventIDEntries(ctx, index, epoch, events)
	if err != nil {
		return err
	}
	for _, event := range events {
		if entry, found := entries[event.ID]; !found || entry.Sequence != event.Sequence || entry.Conflict {
			return ErrEventAuthentication
		}
	}
	return nil
}

// readEventIDEntries reads the first-ID entries of events, with one broker
// request for all of them where the broker supports it.
func (l *Log) readEventIDEntries(ctx context.Context, index jetstream.Stream, epoch string, events []Event) (map[string]eventIDIndexEntry, error) {
	entries := make(map[string]eventIDIndexEntry, len(events))
	info, err := cachedInfoForResolvedStream(index)
	if err != nil {
		return nil, err
	}
	if batch, ok := l.retainedTransport(index, info).(retainedBatchStream); ok && len(events) > 1 {
		ids := make(map[string]string, len(events)) // index subject -> event ID
		for _, event := range events {
			ids[eventIDKeySubject(epoch, event.ID)] = event.ID
		}
		page, err := batch.readLastOf(ctx, slices.Collect(maps.Keys(ids)))
		if err == nil {
			decode := func(verify func(body, tag []byte) error) error {
				for _, raw := range page {
					entry, err := decodeEventIDEntry(raw, epoch, ids[raw.Subject], verify)
					if err != nil {
						return err
					}
					entries[ids[raw.Subject]] = entry
				}
				return nil
			}
			// The key is borrowed once for the batch, not once for each entry.
			if l.eventAuth == nil {
				err = decode(nil)
			} else {
				err = l.eventAuth.WithVerifier(decode)
			}
			if err != nil {
				return nil, err
			}
			return entries, nil
		}
		if !errors.Is(err, errRetainedBatchUnsupported) {
			return nil, err
		}
	}
	for _, event := range events {
		entry, _, found, err := readEventIDEntry(ctx, index, epoch, event.ID, l.eventAuth)
		if err != nil {
			return nil, err
		}
		if found {
			entries[event.ID] = entry
		}
	}
	return entries, nil
}

// positionedEvents hands a reader's events to visit in their order, once their
// positions are proven. Proving one event costs several broker requests and so
// does proving a hundred together, so a long read proves them in windows. The
// first window is one event, because many reads want only that.
type positionedEvents struct {
	log    *Log
	visit  func(Event) error
	window int
	held   []Event
}

const maxPositionWindow = retainedBatchMessages

func (l *Log) positioned(visit func(Event) error) *positionedEvents {
	return &positionedEvents{log: l, visit: visit, window: 1}
}

// add takes the next event. Events held back are visited by a later add or by
// finish.
func (p *positionedEvents) add(ctx context.Context, event Event) error {
	if p.log.eventAuth == nil {
		return p.visit(event)
	}
	p.held = append(p.held, event)
	if len(p.held) < p.window {
		return nil
	}
	p.window = min(p.window*4, maxPositionWindow)
	return p.flush(ctx)
}

func (p *positionedEvents) flush(ctx context.Context) error {
	held := p.held
	p.held = nil
	// If one event of the window does not hold, the ones before it are still
	// delivered, as they are when each is proven on its own.
	together := len(held) > 1 && p.log.verifyAuthenticatedPositions(ctx, held) == nil
	for _, event := range held {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !together {
			if err := p.log.verifyAuthenticatedPosition(ctx, event); err != nil {
				return err
			}
		}
		if err := p.visit(event); err != nil {
			return err
		}
	}
	return nil
}

// finish visits what is still held and then reports readErr, the reader's own
// outcome: events read before a failure are delivered before it is reported.
func (p *positionedEvents) finish(ctx context.Context, readErr error) error {
	if err := p.flush(ctx); err != nil {
		return err
	}
	return readErr
}

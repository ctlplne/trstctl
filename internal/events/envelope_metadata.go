// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/crypto"
)

// EnvelopeMetadata is routing/source identity. It intentionally has no readable
// payload, actor or ciphertext buffer and does not assert body authentication.
// TenantID canonicalizes UUID spelling for routing; stored source stays exact.
type EnvelopeMetadata struct {
	ID            string
	Type          string
	TenantID      string
	Time          time.Time
	SchemaVersion int
	Sequence      uint64
	DeclaredKeyID string
}

func envelopeMetadata(e Event) EnvelopeMetadata {
	result := EnvelopeMetadata{ID: e.ID, Type: e.Type, TenantID: normalizedTenantScope(e.TenantID), Time: e.Time, SchemaVersion: e.SchemaVersion, Sequence: e.Sequence}
	if e.Protection != nil {
		result.DeclaredKeyID = e.Protection.KeyID
	}
	return result
}

// maxIndexedReplayTypes bounds the cursors of one indexed replay. The longest
// list is the certificate metadata a recording verifies.
const maxIndexedReplayTypes = 32

// ReplayTenantTailThrough is ReplayTenantIndexedTypesThrough for a command that
// cannot come back later: it brings a trailing index up to the cut, one page per
// call, before any event is handed out. An index that stops advancing is
// refused with ErrTenantIndexBehind.
func (l *Log) ReplayTenantTailThrough(ctx context.Context, tenantID string, from, through uint64, types []string, fn func(Event) error) error {
	for pages := through/tenantIndexReadLimit + 8; ; pages-- {
		err := l.ReplayTenantIndexedTypesThrough(ctx, tenantID, from, through, types, fn)
		if !errors.Is(err, ErrTenantIndexBehind) || pages == 0 || ctx.Err() != nil {
			return err
		}
	}
}

// ReplayTenantMetadataTypesThrough visits source identities for at most thirty-two
// event types without opening their protected bodies. Pointers must match the
// retained source digest, tenant and type. Callers must keep results private until
// this method succeeds, including its final history-generation check.
func (l *Log) ReplayTenantMetadataTypesThrough(ctx context.Context, tenantID string, from, through uint64, types []string, visit func(EnvelopeMetadata) error) error {
	if visit == nil {
		return errors.New("events: metadata replay requires bounded tenant/type scope")
	}
	return l.replayTenantIndexedTypes(ctx, tenantID, from, through, types, false, func(event Event) error {
		return visit(envelopeMetadata(event))
	})
}

// ReplayTenantIndexedTypesThrough visits the opened events of at most thirty-two
// types for one tenant, in source order, through the tenant index. Unlike
// ReplayTenantTypesThrough it never fetches another tenant's events, so its
// cost follows the tenant's own history of those types. Callers must keep
// results private until this method succeeds, including its final
// history-generation check.
func (l *Log) ReplayTenantIndexedTypesThrough(ctx context.Context, tenantID string, from, through uint64, types []string, fn func(Event) error) error {
	if fn == nil {
		return errors.New("events: indexed typed replay requires bounded tenant/type scope")
	}
	return l.replayTenantIndexedTypes(ctx, tenantID, from, through, types, true, fn)
}

// indexedReplayTypes is the closed set of event types an indexed replay selects.
func indexedReplayTypes(types []string) (map[string]bool, error) {
	if len(types) > maxIndexedReplayTypes {
		return nil, errors.New("events: metadata replay requires bounded tenant/type scope")
	}
	selected := make(map[string]bool, len(types))
	for _, kind := range types {
		if kind == "" || strings.ContainsAny(kind, "*> ") || strings.HasPrefix(kind, ".") || strings.HasSuffix(kind, ".") || strings.Contains(kind, "..") {
			return nil, errors.New("events: invalid metadata event type")
		}
		selected[kind] = true
	}
	return selected, nil
}

func (l *Log) replayTenantIndexedTypes(ctx context.Context, tenantID string, from, through uint64, types []string, open bool, visit func(Event) error) error {
	if l == nil || tenantID == "" || visit == nil {
		return errors.New("events: metadata replay requires bounded tenant/type scope")
	}
	tenantID = normalizedTenantScope(tenantID)
	selected, err := indexedReplayTypes(types)
	if err != nil {
		return err
	}
	if from == 0 {
		from = 1
	}
	return l.withHistoryRead(ctx, func(readCtx context.Context) error {
		name, source, head, err := l.resolveReplayStream(readCtx)
		if err != nil {
			return err
		}
		if through > head {
			return errors.New("events: metadata cut exceeds source head")
		}
		// The head and the retention state must describe the same broker reply.
		// A fresh read after the last callback verifies that the prefix survived.
		state, err := schedulerSafetyForResolvedStream(name, source)
		if err != nil {
			return err
		}
		l.tenantIndexMu.Lock()
		index, epoch, err := l.tenantIndexFor(readCtx, state)
		var covered, indexHead uint64
		if err == nil {
			covered, indexHead, _, err = tenantIndexHead(readCtx, index)
		}
		if err == nil && covered < through {
			cut := min(through, covered+tenantIndexReadLimit)
			_, err = l.indexTenantEventsThrough(readCtx, source, state, cut)
			if err == nil {
				covered, indexHead, _, err = tenantIndexHead(readCtx, index)
			}
		}
		l.tenantIndexMu.Unlock()
		if err != nil {
			return err
		}
		if covered > head {
			// Another reader can have indexed what was appended since this head was
			// read. Only an index past the end of the source is one of another history.
			now, err := l.schedulerSafetySnapshot(readCtx)
			if err != nil {
				return err
			}
			if covered > now.LastSequence || !appendOnlySince(state, now) {
				return ErrGenerationChanged
			}
		}
		if covered < through {
			return ErrTenantIndexBehind
		}
		if l.rejectLegacySchedulerRuns.Load() {
			if err := l.preflightPinnedSchedulerPrefix(readCtx, source, through, state); err != nil {
				return err
			}
		}
		// Start at the first index entry at or after from: stepping over the
		// earlier ones would cost a read for each of them.
		first, err := l.tenantIndexSeek(readCtx, index, indexHead, from)
		if err != nil {
			return err
		}
		cursors := make([]typedReplayCursor, 0, len(selected))
		for kind := range selected {
			cursor := typedReplayCursor{subject: tenantIndexTypedEventSubject(epoch, tenantID, kind)}
			if first <= indexHead {
				if err := cursor.next(readCtx, index, first, indexHead); err != nil {
					return err
				}
			}
			cursors = append(cursors, cursor)
		}
		var lastSource uint64
		positioned := l.positioned(func(event Event) error {
			if open {
				opened, err := l.openProtectedEvent(readCtx, event)
				if err != nil {
					return err
				}
				event = opened
			}
			return visit(event)
		})
		if err := positioned.finish(readCtx, func() error {
			for {
				pick := -1
				for i := range cursors {
					if cursors[i].raw != nil && (pick < 0 || cursors[i].raw.Sequence < cursors[pick].raw.Sequence) {
						pick = i
					}
				}
				if pick < 0 {
					return nil
				}
				cursor := &cursors[pick]
				l.indexEntriesRead.Add(1)
				entry, err := decodeTenantIndexEntry(cursor.raw)
				if err != nil {
					return err
				}
				if entry.SourceSequence <= lastSource {
					return errors.New("events: metadata source order regressed")
				}
				lastSource = entry.SourceSequence
				if entry.SourceSequence > through {
					return nil
				}
				if entry.SourceSequence >= from {
					raw, err := source.GetMsg(readCtx, entry.SourceSequence)
					if !errors.Is(err, jetstream.ErrMsgNotFound) {
						if err != nil {
							return err
						}
						if crypto.SHA256Hex(raw.Data) != entry.Digest {
							return errors.New("events: metadata index differs from source")
						}
						event, err := l.decodeStored(raw.Data, entry.SourceSequence)
						if err != nil {
							return err
						}
						if normalizedTenantScope(event.TenantID) != tenantID || !selected[event.Type] || cursor.raw.Subject != tenantIndexTypedEventSubject(epoch, tenantID, event.Type) {
							return errors.New("events: metadata index selected another scope")
						}
						if err := positioned.add(readCtx, event); err != nil {
							return err
						}
					}
				}
				if cursor.raw.Sequence == indexHead {
					cursor.raw = nil
				} else if err := cursor.next(readCtx, index, cursor.raw.Sequence+1, indexHead); err != nil {
					return err
				}
			}
		}()); err != nil {
			return err
		}
		after, err := l.schedulerSafetySnapshot(readCtx)
		if err != nil {
			return err
		}
		if !appendOnlySince(state, after) || eventIDSourceEpoch(after) != epoch {
			return ErrGenerationChanged
		}
		return nil
	})
}

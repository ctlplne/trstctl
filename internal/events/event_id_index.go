// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/eventauth"
)

const (
	eventIDIndexPrefix    = "TRSTCTL_EVENT_IDS_"
	eventIDIndexSubject   = "trstctl_event_ids"
	eventIDIndexBatch     = uint64(256)
	eventIDIndexReadLimit = uint64(1024)
	// eventIDIndexPublishes bounds the index entries waiting for the broker.
	eventIDIndexPublishes = 64
)

// ErrEventIDIndexBehind means the source has advanced beyond the bounded
// request-side catch-up. The next retry resumes at the durable cursor; absence
// is never inferred from an index that has not inspected the pinned source cut.
var ErrEventIDIndexBehind = errors.New("events: event identity index is behind source history")

type eventIDIndexEntry struct {
	Sequence       uint64 `json:"sequence"`
	Digest         string `json:"digest"`
	Conflict       bool   `json:"conflict,omitempty"`
	Authentication []byte `json:"auth,omitempty"`
}

type eventIDIndexCursor struct {
	Through        uint64 `json:"through"`
	Authentication []byte `json:"auth,omitempty"`
}

func (l *Log) eventIDIndexEpoch(state schedulerSafetyState) string {
	epoch := eventIDSourceEpoch(state)
	if l.eventAuth != nil {
		return "AUTHV1_" + epoch
	}
	return epoch
}

func eventIDSourceEpoch(state schedulerSafetyState) string {
	first := state.FirstSequence
	if state.LastSequence == 0 {
		first = 1 // Empty and first-append states belong to the same epoch.
	}
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%d", state.Name,
		state.Generation, state.created.UTC().Format(time.RFC3339Nano), first, state.NumDeleted)
	return strings.ToUpper(crypto.SHA256Hex([]byte(key)))
}

func eventIDKeySubject(epoch, id string) string {
	return eventIDIndexSubject + "." + epoch + ".key." + crypto.SHA256Hex([]byte(id))
}

func eventIDCursorSubject(epoch string) string {
	return eventIDIndexSubject + "." + epoch + ".cursor"
}

// eventIDIndexFor resolves only a generation-specific, file-backed projection.
// A replacement source cannot see an old generation's identity entries, even if
// its head and event IDs happen to match. The index contains sequence/digest
// facts, never event payloads or credential material.
func (l *Log) eventIDIndexFor(ctx context.Context, state schedulerSafetyState) (jetstream.Stream, string, error) {
	if l.desiredReplicas < 1 {
		return nil, "", errors.New("events: identity projection is unavailable on a read-only external source")
	}
	epoch := l.eventIDIndexEpoch(state)
	name := eventIDIndexPrefix + epoch
	stream, err := l.js.Stream(ctx, name)
	if errors.Is(err, jetstream.ErrStreamNotFound) {
		stream, err = l.js.CreateStream(ctx, jetstream.StreamConfig{
			Name: name, Subjects: []string{eventIDIndexSubject + "." + epoch + ".>"},
			Storage: jetstream.FileStorage, Replicas: l.desiredReplicas,
			MaxMsgs: -1, MaxBytes: -1, MaxMsgsPerSubject: 1, AllowDirect: true,
			Metadata: map[string]string{
				"trstctl.source_epoch": epoch,
				"trstctl.source_name":  state.Name,
			},
		})
		if err != nil {
			// Another replica may have created the same epoch after our probe.
			// Re-read and validate its config; never rewrite an existing index.
			stream, err = l.js.Stream(ctx, name)
		}
	}
	if err != nil {
		return nil, "", fmt.Errorf("events: open identity projection %s: %w", name, err)
	}
	info, err := cachedInfoForResolvedStream(stream)
	if err != nil {
		return nil, "", err
	}
	if info.Config.Name != name || info.Config.Storage != jetstream.FileStorage ||
		info.Config.Replicas != l.desiredReplicas || info.Config.MaxMsgsPerSubject != 1 ||
		info.Config.Retention != jetstream.LimitsPolicy || info.Config.MaxMsgs != -1 ||
		info.Config.MaxBytes != -1 || info.Config.MaxAge != 0 || info.Config.NoAck ||
		info.Config.Mirror != nil || len(info.Config.Sources) != 0 ||
		info.Config.SubjectTransform != nil || info.Config.RePublish != nil ||
		info.Config.AllowRollup || info.Config.AllowMsgTTL ||
		info.Config.SubjectDeleteMarkerTTL != 0 || info.Config.AllowMsgSchedules ||
		len(info.Config.Subjects) != 1 || info.Config.Subjects[0] != eventIDIndexSubject+"."+epoch+".>" ||
		info.Config.Metadata["trstctl.source_epoch"] != epoch ||
		info.Config.Metadata["trstctl.source_name"] != state.Name {
		return nil, "", errors.New("events: identity projection durability or source epoch differs from required configuration")
	}
	return stream, epoch, nil
}

func indexAuthenticationBody(subject string, canonical []byte) []byte {
	body := make([]byte, 0, len(subject)+1+len(canonical))
	body = append(body, subject...)
	body = append(body, 0)
	return append(body, canonical...)
}

func (l *Log) marshalEventIDEntry(epoch, id string, entry eventIDIndexEntry) ([]byte, error) {
	if l.eventAuth == nil {
		return json.Marshal(entry)
	}
	entry.Authentication = nil
	canonical, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	entry.Authentication, err = l.eventAuth.Sign(indexAuthenticationBody(eventIDKeySubject(epoch, id), canonical))
	if err != nil {
		return nil, err
	}
	return json.Marshal(entry)
}

func (l *Log) marshalEventIDCursor(epoch string, cursor eventIDIndexCursor) ([]byte, error) {
	if l.eventAuth == nil {
		return json.Marshal(cursor)
	}
	cursor.Authentication = nil
	canonical, err := json.Marshal(cursor)
	if err != nil {
		return nil, err
	}
	cursor.Authentication, err = l.eventAuth.Sign(indexAuthenticationBody(eventIDCursorSubject(epoch), canonical))
	if err != nil {
		return nil, err
	}
	return json.Marshal(cursor)
}

func readEventIDCursor(ctx context.Context, stream jetstream.Stream, epoch string, authenticator *eventauth.File) (uint64, uint64, error) {
	raw, err := stream.GetLastMsgForSubject(ctx, eventIDCursorSubject(epoch))
	if errors.Is(err, jetstream.ErrMsgNotFound) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	var cursor eventIDIndexCursor
	if err := json.Unmarshal(raw.Data, &cursor); err != nil {
		return 0, 0, fmt.Errorf("events: decode identity projection cursor: %w", err)
	}
	if authenticator != nil {
		tag := cursor.Authentication
		cursor.Authentication = nil
		canonical, err := json.Marshal(cursor)
		if err != nil {
			return 0, 0, err
		}
		if err := authenticator.Verify(indexAuthenticationBody(eventIDCursorSubject(epoch), canonical), tag); err != nil {
			return 0, 0, err
		}
		cursor.Authentication = tag
		encoded, err := json.Marshal(cursor)
		if err != nil || !bytes.Equal(encoded, raw.Data) {
			return 0, 0, ErrEventAuthentication
		}
	}
	return cursor.Through, raw.Sequence, nil
}

func readEventIDEntry(ctx context.Context, stream jetstream.Stream, epoch, eventID string, authenticator *eventauth.File) (eventIDIndexEntry, uint64, bool, error) {
	raw, err := stream.GetLastMsgForSubject(ctx, eventIDKeySubject(epoch, eventID))
	if errors.Is(err, jetstream.ErrMsgNotFound) {
		return eventIDIndexEntry{}, 0, false, nil
	}
	if err != nil {
		return eventIDIndexEntry{}, 0, false, err
	}
	var verify func(body, tag []byte) error
	if authenticator != nil {
		verify = authenticator.Verify
	}
	entry, err := decodeEventIDEntry(raw, epoch, eventID, verify)
	if err != nil {
		return eventIDIndexEntry{}, 0, false, err
	}
	return entry, raw.Sequence, true, nil
}

func decodeEventIDEntry(raw *jetstream.RawStreamMsg, epoch, eventID string,
	verify func(body, tag []byte) error) (eventIDIndexEntry, error) {
	var entry eventIDIndexEntry
	if err := json.Unmarshal(raw.Data, &entry); err != nil {
		return eventIDIndexEntry{}, fmt.Errorf("events: decode identity projection entry: %w", err)
	}
	if verify != nil {
		tag := entry.Authentication
		entry.Authentication = nil
		canonical, err := json.Marshal(entry)
		if err != nil {
			return eventIDIndexEntry{}, err
		}
		if err := verify(indexAuthenticationBody(eventIDKeySubject(epoch, eventID), canonical), tag); err != nil {
			return eventIDIndexEntry{}, err
		}
		entry.Authentication = tag
		encoded, err := json.Marshal(entry)
		if err != nil || !bytes.Equal(encoded, raw.Data) {
			return eventIDIndexEntry{}, ErrEventAuthentication
		}
	}
	if entry.Sequence == 0 || len(entry.Digest) != 64 {
		return eventIDIndexEntry{}, errors.New("events: malformed identity projection entry")
	}
	return entry, nil
}

// pendingEventID is one new index entry on its way to the broker.
type pendingEventID struct {
	event    Event
	subject  string
	digest   string
	sequence uint64
	ack      jetstream.PubAckFuture
}

// publishEventID sends the first index entry for raw's identity without waiting
// for the broker. Entries of different identities do not depend on each other,
// so a page of them travels together; settleEventID confirms each one.
func (l *Log) publishEventID(index jetstream.Stream, epoch string, raw *jetstream.RawStreamMsg) (*pendingEventID, error) {
	event, err := l.decodeUncounted(raw.Data, raw.Sequence)
	if err != nil {
		return nil, err
	}
	if event.ID == "" {
		return nil, nil
	}
	entry := &pendingEventID{event: event, subject: eventIDKeySubject(epoch, event.ID), digest: crypto.SHA256Hex(raw.Data), sequence: raw.Sequence}
	payload, err := l.marshalEventIDEntry(epoch, event.ID, eventIDIndexEntry{Sequence: entry.sequence, Digest: entry.digest})
	if err != nil {
		return nil, err
	}
	entry.ack, err = l.js.PublishAsync(entry.subject, payload,
		jetstream.WithExpectStream(index.CachedInfo().Config.Name), jetstream.WithExpectLastSequencePerSubject(0))
	if err != nil {
		return nil, fmt.Errorf("events: publish identity projection entry: %w", err)
	}
	return entry, nil
}

// settleEventID waits for one entry's acknowledgement and resolves a refusal.
func (l *Log) settleEventID(ctx context.Context, source, index jetstream.Stream, epoch string, pending *pendingEventID) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-pending.ack.Ok():
		return nil
	case <-pending.ack.Err():
	}
	event, subject := pending.event, pending.subject
	// The first-write CAS failed. Read the winner and compare its immutable
	// canonical envelope. Unique IDs use one broker write, not a read and write.
	for attempt := 0; attempt < 4; attempt++ {
		entry, last, found, err := readEventIDEntry(ctx, index, epoch, event.ID, l.eventAuth)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("events: identity projection rejected a first entry without a canonical winner")
		}
		canonicalRaw, err := source.GetMsg(ctx, entry.Sequence)
		if err != nil {
			return fmt.Errorf("events: identity projection canonical seq %d: %w", entry.Sequence, err)
		}
		if crypto.SHA256Hex(canonicalRaw.Data) != entry.Digest {
			return errors.New("events: identity projection differs from retained canonical envelope")
		}
		canonical, err := l.decodeStored(canonicalRaw.Data, entry.Sequence)
		if err != nil || canonical.ID != event.ID {
			return errors.New("events: identity projection canonical ID differs from retained history")
		}
		if l.eventAuth != nil && entry.Sequence != pending.sequence {
			return ErrEventAuthentication
		}
		if sameRetainedEvent(canonical, event) || entry.Conflict {
			return nil
		}
		entry.Conflict = true
		payload, err := l.marshalEventIDEntry(epoch, event.ID, entry)
		if err != nil {
			return err
		}
		if _, err := l.js.Publish(ctx, subject, payload,
			jetstream.WithExpectStream(index.CachedInfo().Config.Name), jetstream.WithExpectLastSequencePerSubject(last)); err == nil {
			return nil
		}
	}
	return errors.New("events: identity projection concurrent update did not converge")
}

// indexEventIDsThrough writes each event identity before its covered cursor.
// A crash between those writes only repeats an idempotent indexed entry. The
// caller holds a history read view, and each invocation processes a finite cut.
func (l *Log) indexEventIDsThrough(ctx context.Context, source jetstream.Stream, state schedulerSafetyState, through uint64) (uint64, error) {
	index, epoch, err := l.eventIDIndexFor(ctx, state)
	if err != nil {
		return 0, err
	}
	covered, cursorSequence, err := readEventIDCursor(ctx, index, epoch, l.eventAuth)
	if err != nil {
		return 0, err
	}
	covered, _, err = l.indexEventIDsFrom(ctx, source, index, epoch, state, covered, cursorSequence, through)
	return covered, err
}

// indexEventIDsFrom is indexEventIDsThrough for a caller that has just opened the
// index and read its durable cursor: covered, at cursorSequence. It returns the
// cursor it leaves.
func (l *Log) indexEventIDsFrom(ctx context.Context, source, index jetstream.Stream, epoch string, state schedulerSafetyState,
	covered, cursorSequence, through uint64) (uint64, uint64, error) {
	if covered > state.LastSequence {
		return 0, 0, errors.New("events: identity projection cursor is beyond source head")
	}
	if through <= covered {
		return covered, cursorSequence, nil
	}
	var page []*pendingEventID
	settle := func() error {
		for _, entry := range page {
			if err := l.settleEventID(ctx, source, index, epoch, entry); err != nil {
				return err
			}
		}
		page = page[:0]
		return nil
	}
	err := readRetainedThrough(ctx, source, covered+1, through, func(raw *jetstream.RawStreamMsg) error {
		entry, err := l.publishEventID(index, epoch, raw)
		if err != nil || entry == nil {
			return err
		}
		if page = append(page, entry); len(page) < eventIDIndexPublishes {
			return nil
		}
		return settle()
	})
	if err = errors.Join(err, settle()); err != nil {
		return covered, cursorSequence, err
	}
	after, err := l.schedulerSafetySnapshot(ctx)
	if err != nil {
		return covered, cursorSequence, err
	}
	if !appendOnlySince(state, after) || l.eventIDIndexEpoch(after) != epoch {
		return covered, cursorSequence, ErrGenerationChanged
	}
	payload, err := l.marshalEventIDCursor(epoch, eventIDIndexCursor{Through: through})
	if err != nil {
		return covered, cursorSequence, err
	}
	for attempt := 0; attempt < 4; attempt++ {
		if ack, err := l.js.Publish(ctx, eventIDCursorSubject(epoch), payload,
			jetstream.WithExpectStream(index.CachedInfo().Config.Name),
			jetstream.WithExpectLastSequencePerSubject(cursorSequence)); err == nil {
			return through, ack.Sequence, nil
		}
		// Every entry through this cut was already written. A competing
		// replica may have advanced an earlier cursor; CAS from its durable
		// sequence without replaying the source or moving the cursor back.
		current, sequence, err := readEventIDCursor(ctx, index, epoch, l.eventAuth)
		if err != nil {
			return covered, cursorSequence, err
		}
		if current >= through {
			return current, sequence, nil
		}
		cursorSequence = sequence
	}
	return covered, cursorSequence, errors.New("events: identity projection cursor contention did not converge")
}

// eventIDIndexerInterval is how often the background identity indexer looks
// for unindexed history when no append has woken it.
const eventIDIndexerInterval = 5 * time.Second

// Authenticated federation readers cannot write the producer's first-ID index.
// Keep every signed event visible to those readers within the federation RPO.
const eventIDIndexerAuthenticatedInterval = 500 * time.Millisecond

// Without event authentication, the background indexer wakes every
// eventIDIndexerKickEvery appends and indexes only once the projection is
// eventIDIndexerLag events behind. Authenticated federation readers cannot
// advance the producer's index, so their producer indexes each new event on
// a short timer. The timer performs bounded pages on its own worker and never
// blocks an append.
const (
	eventIDIndexerKickEvery = 128
	eventIDIndexerLag       = eventIDIndexReadLimit / 2
)

// startEventIDIndexer runs the background identity indexer until Close.
func (l *Log) startEventIDIndexer() {
	ctx, cancel := context.WithCancel(context.Background())
	l.idIndexKick = make(chan struct{}, 1)
	l.idIndexStop = cancel
	l.idIndexDone = make(chan struct{})
	go func() {
		defer close(l.idIndexDone)
		interval := eventIDIndexerInterval
		if l.eventAuth != nil {
			interval = eventIDIndexerAuthenticatedInterval
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-l.idIndexKick:
			case <-ticker.C:
			}
			// A failed round (a generation switch, a broker error) leaves the
			// durable cursor where it was; the next wake resumes from it.
			_ = l.catchUpEventIDIndex(ctx)
			_ = l.catchUpTenantIndex(ctx)
		}
	}()
}

// kickEventIDIndexer wakes the background indexer without blocking, once
// every eventIDIndexerKickEvery appends.
func (l *Log) kickEventIDIndexer() {
	if l.idIndexKick == nil || l.idIndexAppends.Add(1)%eventIDIndexerKickEvery != 0 {
		return
	}
	select {
	case l.idIndexKick <- struct{}{}:
	default:
	}
}

// stopEventIDIndexer ends the background indexer and waits for it.
func (l *Log) stopEventIDIndexer() {
	l.idIndexCloseOnce.Do(func() {
		if l.idIndexStop != nil {
			l.idIndexStop()
			<-l.idIndexDone
		}
	})
}

// catchUpEventIDIndex advances the identity projection to the head one page at
// a time; each page takes and releases the history read view and the index
// lock, so a lookup or a history rewrite never waits behind a long catch-up.
func (l *Log) catchUpEventIDIndex(ctx context.Context) error {
	covered, head, err := l.EventIDIndexCovered(ctx)
	lag := eventIDIndexerLag
	if l.eventAuth != nil {
		lag = 1
	}
	if err != nil || head < covered+lag {
		return err
	}
	for ctx.Err() == nil {
		done, err := l.indexEventIDPage(ctx)
		if err != nil || done {
			return err
		}
	}
	return ctx.Err()
}

// EventIDIndexCovered reports how far the identity projection has indexed the
// current source generation and that generation's head: the projection's lag
// is head - covered. It reads and writes nothing else.
func (l *Log) EventIDIndexCovered(ctx context.Context) (covered, head uint64, err error) {
	err = l.withHistoryRead(ctx, func(readCtx context.Context) error {
		var name string
		name, _, head, err = l.resolveReplayStream(readCtx)
		if err != nil {
			return err
		}
		state, err := l.schedulerSafetySnapshot(readCtx)
		if err != nil {
			return err
		}
		if state.Name != name {
			return ErrGenerationChanged
		}
		index, epoch, err := l.eventIDIndexFor(readCtx, state)
		if err != nil {
			return err
		}
		covered, _, err = readEventIDCursor(readCtx, index, epoch, l.eventAuth)
		return err
	})
	return covered, head, err
}

// indexEventIDPage indexes at most one page past the durable cursor and
// reports whether the projection had already reached the pinned head.
func (l *Log) indexEventIDPage(ctx context.Context) (bool, error) {
	done := false
	err := l.withHistoryRead(ctx, func(readCtx context.Context) error {
		name, source, head, err := l.resolveReplayStream(readCtx)
		if err != nil {
			return err
		}
		state, err := l.schedulerSafetySnapshot(readCtx)
		if err != nil {
			return err
		}
		if state.Name != name || state.LastSequence < head {
			return ErrGenerationChanged
		}
		l.idIndexMu.Lock()
		defer l.idIndexMu.Unlock()
		index, epoch, err := l.eventIDIndexFor(readCtx, state)
		if err != nil {
			return err
		}
		covered, _, err := readEventIDCursor(readCtx, index, epoch, l.eventAuth)
		if err != nil {
			return err
		}
		if covered >= head {
			done = true
			return nil
		}
		_, err = l.indexEventIDsThrough(readCtx, source, state, min(head, covered+eventIDIndexBatch))
		return err
	})
	return done, err
}

func (l *Log) warmEventIDIndex(ctx context.Context) error {
	// A concurrent privacy rewrite must not delete the old index while startup
	// is rebuilding it. The shared history view pins one source generation until
	// both its cursor and the obsolete-index cleanup are durable.
	return l.withHistoryRead(ctx, func(readCtx context.Context) error {
		_, source, head, err := l.resolveReplayStream(readCtx)
		if err != nil {
			return err
		}
		state, err := l.schedulerSafetySnapshot(readCtx)
		if err != nil {
			return err
		}
		l.idIndexMu.Lock()
		defer l.idIndexMu.Unlock()
		for {
			index, epoch, err := l.eventIDIndexFor(readCtx, state)
			if err != nil {
				return err
			}
			covered, _, err := readEventIDCursor(readCtx, index, epoch, l.eventAuth)
			if err != nil {
				return err
			}
			if covered > head {
				current, err := l.schedulerSafetySnapshot(readCtx)
				if err != nil {
					return err
				}
				if !appendOnlySince(state, current) || current.LastSequence < covered {
					return errors.New("events: identity projection cursor exceeds source head during startup")
				}
			}
			if covered >= head {
				return l.deleteEventIDIndexesExcept(readCtx, state.Name, epoch)
			}
			cut := min(head, covered+eventIDIndexBatch)
			if _, err := l.indexEventIDsThrough(readCtx, source, state, cut); err != nil {
				return err
			}
		}
	})
}

// deleteEventIDIndexesExcept removes obsolete identity facts at a history
// cutover or during cold recovery. An erased event ID must not survive in an
// older generation's hash subject after its source stream has been scrubbed.
// The caller owns the history cutover/read view; it never deletes the active
// epoch. This enumerates only stream metadata, not the event source.
func (l *Log) deleteEventIDIndexesExcept(ctx context.Context, sourceName, keepEpoch string) error {
	if sourceName == "" {
		return errors.New("events: identity projection cleanup requires a source stream")
	}
	lister := l.js.StreamNames(ctx, jetstream.WithStreamListSubject(eventIDIndexSubject+".>"))
	for name := range lister.Name() {
		if !strings.HasPrefix(name, eventIDIndexPrefix) || name == eventIDIndexPrefix+keepEpoch {
			continue
		}
		stream, err := l.js.Stream(ctx, name)
		if errors.Is(err, jetstream.ErrStreamNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("events: inspect identity projection %s: %w", name, err)
		}
		info, err := cachedInfoForResolvedStream(stream)
		if err != nil {
			return err
		}
		if info.Config.Metadata["trstctl.source_name"] != sourceName {
			continue
		}
		if err := l.js.DeleteStream(ctx, name); err != nil && !errors.Is(err, jetstream.ErrStreamNotFound) {
			return fmt.Errorf("events: delete obsolete identity projection %s: %w", name, err)
		}
	}
	if err := lister.Err(); err != nil {
		return fmt.Errorf("events: list identity projections: %w", err)
	}
	return nil
}

func (l *Log) discardEventIDIndexesAtCutover(ctx context.Context, sourceName string) error {
	l.idIndexMu.Lock()
	defer l.idIndexMu.Unlock()
	if err := l.deleteEventIDIndexesExcept(ctx, sourceName, ""); err != nil {
		return err
	}
	l.metadata.mu.Lock()
	l.metadata.reset()
	l.metadata.mu.Unlock()
	l.tenantIndexMu.Lock()
	defer l.tenantIndexMu.Unlock()
	return l.deleteTenantIndexesExcept(ctx, sourceName, "")
}

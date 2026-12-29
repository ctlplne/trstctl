// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/schedulerhistory"
)

// A question about the history does not read all of it again. The service
// remembers, per tenant and in memory only, what it found when it inspected each
// retained entry: where it is, the digest of its bytes, its time and type, and
// the chain head after it. No payload, actor or other personal data is kept.
//
// The memory holds while the source generation only grows, and for one archived
// prefix and one set of erased subjects. Any change throws it away. Every record
// an answer returns, and every record a search by content looks at, is read from
// the source again and compared with the remembered digest.
const (
	// rememberedEntryBytes is what one entry takes, with the slack of a growing list.
	rememberedEntryBytes = 128
	// unboundedEntries is the bound where nothing limits the memory of the process.
	unboundedEntries = 8_000_000
	// historyChunk is how many entries are read, opened and inspected together.
	historyChunk = 1024
	// historyScans bounds the long reads that run at once, so that questions
	// leave processors for issuance.
	historyScans = 2
)

// anchoredEventType mirrors auditanchor.EventTypeAnchored, and
// AnchorEventIDPrefix starts the ID of every anchor taken over records that
// withhold sealed values.
const (
	anchoredEventType   = "audit.anchored"
	AnchorEventIDPrefix = "audit-anchor-v2-"
)

var errHistoryDiffers = errors.New("audit: the retained history differs from what was inspected; ask again")

// ErrHistoryTooLong says that a tenant keeps more entries than this server can work
// with in the memory it has.
var ErrHistoryTooLong = errors.New("audit: the change history is longer than this server can search with the memory it has")

// rememberedEntriesBound is how many entries of all tenants a quarter of the memory of
// this process holds.
func rememberedEntriesBound() int {
	limit := debug.SetMemoryLimit(-1)
	if limit <= 0 || limit == math.MaxInt64 {
		return unboundedEntries
	}
	return max(int(limit/4/rememberedEntryBytes), historyChunk)
}

type rememberedEntry struct {
	source     uint64
	seconds    int64
	nanos      int32
	typ        uint32
	key        int32 // index into keys, -1 for an unprotected entry
	recordSize uint32
	viewSize   uint32
	erasedSize uint32
	digest     [32]byte
	head       [32]byte // zero below the archived floor
}

type rememberedKey struct{ tenantID, keyID string }

type rememberedHistory struct {
	stamp     events.TenantStamp
	binding   string
	lastIndex uint64
	entries   []rememberedEntry
	types     []string
	typeIDs   map[string]uint32
	keys      []rememberedKey
	keyIDs    map[rememberedKey]int32
	// recordedThrough is the last tenant sequence that a timestamp taken before
	// sealed values were withheld commits to. Those records keep their form, so
	// that the timestamp still verifies against a new export.
	recordedThrough uint64
}

type historySlot struct {
	gate    chan struct{}
	history *rememberedHistory
	used    time.Time
	size    int
}

type historyCache struct {
	mu    sync.Mutex
	slots map[string]*historySlot
	scans chan struct{}
	most  int // entries of all tenants
	chunk int
}

func newHistoryCache() *historyCache {
	return &historyCache{slots: map[string]*historySlot{}, scans: make(chan struct{}, historyScans), most: rememberedEntriesBound(), chunk: historyChunk}
}

func acquire(ctx context.Context, gate chan struct{}) error {
	select {
	case gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// slot returns the one place where the tenant's history is remembered, so that
// two questions at once do not inspect it twice.
func (c *historyCache) slot(key string) *historySlot {
	c.mu.Lock()
	defer c.mu.Unlock()
	slot := c.slots[key]
	if slot == nil {
		slot = &historySlot{gate: make(chan struct{}, 1)}
		c.slots[key] = slot
	}
	slot.used = time.Now()
	return slot
}

// bound drops the least recently used histories until the rest fit.
func (c *historyCache) bound(current string, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if slot := c.slots[current]; slot != nil {
		slot.size = size
	}
	for {
		total, oldest := 0, ""
		for key, slot := range c.slots {
			total += slot.size
			if slot.size > 0 && key != current && (oldest == "" || slot.used.Before(c.slots[oldest].used)) {
				oldest = key
			}
		}
		if total <= c.most || oldest == "" {
			return
		}
		delete(c.slots, oldest)
	}
}

// knownHistory is the remembered history as one question sees it: a fixed cut,
// with what holds for this question only.
type knownHistory struct {
	service   *Service
	tenantID  string
	view      *events.TenantView
	redactor  privacy.Redactor
	seed      string
	base      uint64
	first     int // index of the first entry past the archived floor
	entries   []rememberedEntry
	types     []string
	keys      []rememberedKey
	destroyed []bool
	through   uint64 // recordedThrough
}

// remember brings the tenant's history up to the present head. Everything it
// returns has been inspected. Call it inside WithHistoryRead.
func (s *Service) remember(ctx context.Context, tenantID string) (*knownHistory, error) {
	return s.rememberSome(ctx, tenantID, 0)
}

// rememberSome is remember for at most so many chunks, or for all of them with 0. It
// returns errMoreHistory when entries are left; what it read stays remembered.
func (s *Service) rememberSome(ctx context.Context, tenantID string, chunks int) (*knownHistory, error) {
	// A question that ignores the archived floor is a different chain.
	cacheKey := tenantID
	if s.checkpoints == nil {
		cacheKey = "\x00" + tenantID
	}
	slot := s.history.slot(cacheKey)
	if err := acquire(ctx, slot.gate); err != nil {
		return nil, err
	}
	defer func() { <-slot.gate }()

	head, err := s.log.LastSequence(ctx)
	if err != nil {
		return nil, err
	}
	view, err := s.log.OpenTenantView(ctx, tenantID, head)
	if err != nil {
		return nil, err
	}
	from, seed, base, err := s.searchSeed(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	redactor, err := s.redactor(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	binding := historyBinding(from, seed, base, redactor.Refs)
	h := slot.history
	if h == nil || h.binding != binding || !view.Extends(h.stamp) {
		h = s.newHistory(binding)
	}
	through, err := s.oldAnchorsThrough(ctx, view, tenantID, h.lastIndex)
	if err != nil {
		return nil, err
	}
	if through > h.recordedThrough {
		if len(h.entries) > 0 {
			h = s.newHistory(binding)
		}
		h.recordedThrough = through
	}
	h.stamp, slot.history = view.Stamp(), h
	err = s.inspect(ctx, view, h, inspection{tenantID: tenantID, redactor: redactor, from: from, seed: seed, base: base, chunks: chunks})
	if errors.Is(err, ErrHistoryTooLong) {
		slot.history = nil
	}
	s.history.bound(cacheKey, slot.remembered())
	if err != nil {
		return nil, err
	}
	known := &knownHistory{service: s, tenantID: tenantID, view: view, redactor: redactor, seed: seed, base: base,
		entries: h.entries, types: h.types, keys: h.keys, through: h.recordedThrough}
	known.first = sort.Search(len(h.entries), func(i int) bool { return h.entries[i].source >= from })
	// The custodian answers for every key the history uses, or the question
	// fails, as it does when every event is opened for it.
	known.destroyed = make([]bool, len(known.keys))
	for i, key := range known.keys {
		if known.destroyed[i], err = s.log.CheckEventKey(ctx, key.tenantID, key.keyID); err != nil {
			return nil, err
		}
	}
	return known, nil
}

func (s *historySlot) remembered() int {
	if s.history == nil {
		return 0
	}
	return len(s.history.entries)
}

func (s *Service) newHistory(binding string) *rememberedHistory {
	h := &rememberedHistory{binding: binding, typeIDs: map[string]uint32{}, keyIDs: map[rememberedKey]int32{}}
	if s.recordedSealed {
		h.recordedThrough = ^uint64(0)
	}
	return h
}

func (s *Service) forget(tenantID string) {
	s.history.mu.Lock()
	defer s.history.mu.Unlock()
	delete(s.history.slots, tenantID)
	delete(s.history.slots, "\x00"+tenantID)
}

func historyBinding(from uint64, seed string, base uint64, erased map[string]struct{}) string {
	refs := make([]string, 0, len(erased))
	for ref := range erased {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	return strconv.FormatUint(from, 10) + "/" + seed + "/" + strconv.FormatUint(base, 10) + "/" +
		crypto.SHA256Hex([]byte(strings.Join(refs, "\n")))
}

// oldAnchorsThrough returns the last tenant sequence that an anchor without
// AnchorEventIDPrefix covers, among the anchors not yet inspected.
func (s *Service) oldAnchorsThrough(ctx context.Context, view *events.TenantView, tenantID string, after uint64) (uint64, error) {
	var through uint64
	err := view.PositionsOfType(ctx, anchoredEventType, after, func(page []events.TenantPosition) error {
		anchors, err := view.Read(ctx, page, false)
		if err != nil {
			return err
		}
		if err := s.log.OpenBatch(ctx, anchors); err != nil {
			return err
		}
		for _, anchor := range anchors {
			if anchor.Sequence == 0 || anchor.TenantID != tenantID || strings.HasPrefix(anchor.ID, AnchorEventIDPrefix) {
				continue
			}
			var payload struct {
				Through uint64 `json:"through_sequence"`
			}
			// An anchor that can no longer be read may cover everything.
			if json.Unmarshal(anchor.Data, &payload) != nil || payload.Through == 0 {
				payload.Through = ^uint64(0)
			}
			through = max(through, payload.Through)
		}
		return nil
	})
	return through, err
}

type inspection struct {
	tenantID string
	redactor privacy.Redactor
	from     uint64
	seed     string
	base     uint64
	chunks   int // stop after so many, 0 for never
}

// errMoreHistory ends an inspection that was asked for a part only.
var errMoreHistory = errors.New("audit: more of the history is left to inspect")

// readChunk is one run of source entries, read, verified and opened.
type readChunk struct {
	positions []events.TenantPosition
	read      []events.Event
	err       error
}

// readChunks reads the entries after position after, one chunk ahead of the
// reader of its result.
func (s *Service) readChunks(ctx context.Context, view *events.TenantView, after uint64) <-chan readChunk {
	chunks := make(chan readChunk, 1)
	go func() {
		defer close(chunks)
		send := func(positions []events.TenantPosition) error {
			chunk := readChunk{positions: positions}
			chunk.read, chunk.err = view.Read(ctx, positions, false)
			if chunk.err == nil {
				chunk.err = s.log.OpenBatch(ctx, chunk.read)
			}
			select {
			case chunks <- chunk:
				return chunk.err
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		var pending []events.TenantPosition
		err := view.Positions(ctx, after, func(page []events.TenantPosition) error {
			pending = append(pending, page...)
			for size := s.history.chunk; len(pending) >= size; pending = pending[size:] {
				if err := send(pending[:size:size]); err != nil {
					return err
				}
			}
			return nil
		})
		if err == nil && len(pending) > 0 {
			err = send(pending)
		}
		if err != nil {
			select {
			case chunks <- readChunk{err: err}:
			case <-ctx.Done():
			}
		}
	}()
	return chunks
}

// inspect reads, checks and remembers the entries after the last one it has.
// What it finished stays remembered when it stops early.
func (s *Service) inspect(ctx context.Context, view *events.TenantView, h *rememberedHistory, in inspection) error {
	readCtx, cancel := context.WithCancel(ctx)
	chunks := s.readChunks(readCtx, view, h.lastIndex)
	long := false
	defer func() {
		cancel()
		for range chunks { // wait until the reader has stopped using the view
		}
		if long {
			<-s.history.scans
		}
	}()
	read := 0
	for chunk := range chunks {
		if chunk.err != nil {
			return chunk.err
		}
		if in.chunks > 0 && read == in.chunks {
			return errMoreHistory
		}
		read++
		if !long && len(chunk.positions) == s.history.chunk {
			if err := acquire(ctx, s.history.scans); err != nil {
				return err
			}
			long = true
		}
		if err := s.inspectChunk(h, chunk, in); err != nil {
			return err
		}
		if len(h.entries) > s.history.most {
			return fmt.Errorf("%w: it holds %d entries, and this history has more. Give the control plane more memory "+
				"(about 512 MiB for each further million), or archive older entries", ErrHistoryTooLong, s.history.most)
		}
	}
	// A reader that stopped because the caller went away closes without an error.
	return context.Cause(ctx)
}

func (s *Service) inspectChunk(h *rememberedHistory, chunk readChunk, in inspection) error {
	positions, read := chunk.positions, chunk.read
	next := len(h.entries)
	past := next // entries past the floor already remembered
	past -= sort.Search(next, func(i int) bool { return h.entries[i].source >= in.from })
	added := make([]rememberedEntry, 0, len(read))
	var chosen []int      // index into read of each added entry
	var ordinals []uint64 // and its tenant sequence, 0 below the floor
	var keys []rememberedKey
	for i, e := range read {
		if e.Sequence == 0 {
			continue // retention removed it
		}
		if e.Protection != nil {
			keys = append(keys, rememberedKey{tenantID: e.TenantID, keyID: e.Protection.KeyID})
		}
		if e.TenantID != in.tenantID {
			continue
		}
		entry := rememberedEntry{source: e.Sequence, seconds: e.Time.Unix(), nanos: int32(e.Time.Nanosecond()), // #nosec G115 -- below one billion (CWE-190)
			typ: h.typeID(e.Type), key: -1, digest: positions[i].Digest}
		if e.Protection != nil {
			entry.key = h.keyID(rememberedKey{tenantID: e.TenantID, keyID: e.Protection.KeyID})
		}
		ordinal := uint64(0)
		if e.Sequence >= in.from {
			ordinal = in.base + uint64(past) + 1 // #nosec G115 -- a count of entries (CWE-190)
			past++
		}
		added, chosen, ordinals = append(added, entry), append(chosen, i), append(ordinals, ordinal)
	}
	records := make([]Record, len(added))
	if err := events.InParallel(len(added), func(n int) error {
		e := read[chosen[n]]
		unsafe, inspectErr := schedulerhistory.RequiresSanitation(e.Type, e.SchemaVersion, e.Data)
		if inspectErr != nil || unsafe {
			return schedulerhistory.ErrSanitationRequired
		}
		if ordinals[n] == 0 {
			return nil
		}
		record, redacted, err := auditRecord(e, in.redactor, ordinals[n], ordinals[n] > h.recordedThrough)
		if err != nil {
			return err
		}
		records[n] = record
		return added[n].measure(e, record, redacted)
	}); err != nil {
		return err
	}
	for _, key := range keys {
		h.keyID(key)
	}
	previous := in.seed
	if next > 0 && h.entries[next-1].source >= in.from {
		previous = hex.EncodeToString(h.entries[next-1].head[:])
	}
	for i := range added {
		if ordinals[i] == 0 {
			continue
		}
		var err error
		previous, err = link(previous, records[i])
		if err != nil {
			return err
		}
		if _, err = hex.Decode(added[i].head[:], []byte(previous)); err != nil {
			return err
		}
	}
	h.entries = append(h.entries, added...)
	h.lastIndex = positions[len(positions)-1].Index
	return nil
}

// measure records the sizes the result limit counts, so that a question by time
// or type knows them without reading.
func (entry *rememberedEntry) measure(e events.Event, record Record, redacted events.Event) error {
	wire, err := json.Marshal(record)
	if err != nil {
		return err
	}
	entry.recordSize = uint32(len(wire)) // #nosec G115 -- one event is bounded far below 4 GiB (CWE-190)
	if e.Protection == nil {
		return nil
	}
	for _, view := range []struct {
		event ReadableEvent
		size  *uint32
	}{
		{readableEvent(record, redacted, e.SensitiveErased), &entry.viewSize},
		{ReadableEvent{Sequence: record.Sequence, ID: record.ID, SensitiveErased: true}, &entry.erasedSize},
	} {
		wire, err := json.Marshal(view.event)
		if err != nil {
			return err
		}
		*view.size = uint32(len(wire)) // #nosec G115 -- a record is far below 4 GiB (CWE-190)
	}
	return nil
}

func readableEvent(record Record, redacted events.Event, erased bool) ReadableEvent {
	return ReadableEvent{Sequence: record.Sequence, ID: record.ID, Data: append(json.RawMessage(nil), redacted.Data...),
		Actor: redacted.Actor, SensitiveErased: erased}
}

func (h *rememberedHistory) typeID(eventType string) uint32 {
	id, ok := h.typeIDs[eventType]
	if !ok {
		id = uint32(len(h.types)) // #nosec G115 -- a catalog of event types (CWE-190)
		h.types, h.typeIDs[eventType] = append(h.types, eventType), id
	}
	return id
}

func (h *rememberedHistory) keyID(key rememberedKey) int32 {
	id, ok := h.keyIDs[key]
	if !ok {
		id = int32(len(h.keys)) // #nosec G115 -- a tenant has few keys (CWE-190)
		h.keys, h.keyIDs[key] = append(h.keys, key), id
	}
	return id
}

func (k *knownHistory) typeOf(i int) string { return k.types[k.entries[i].typ] }

func (k *knownHistory) timeOf(i int) time.Time {
	return time.Unix(k.entries[i].seconds, int64(k.entries[i].nanos)).UTC()
}

func (k *knownHistory) ordinal(i int) uint64 {
	return k.base + uint64(i-k.first) + 1 // #nosec G115 -- i is at or past first (CWE-190)
}

// prior is the chain head that entry i continues from.
func (k *knownHistory) prior(i int) string {
	if i == k.first {
		return k.seed
	}
	return hex.EncodeToString(k.entries[i-1].head[:])
}

func (k *knownHistory) head() ChainPosition {
	n := len(k.entries)
	if n == k.first {
		return ChainPosition{Sequence: k.base, Head: k.seed}
	}
	return ChainPosition{Sequence: k.ordinal(n - 1), Head: hex.EncodeToString(k.entries[n-1].head[:]),
		Time: k.timeOf(n - 1), Type: k.typeOf(n - 1)}
}

// fetch reads and opens the entries at the given indexes, in order.
func (k *knownHistory) fetch(ctx context.Context, indexes []int) ([]events.Event, error) {
	positions := make([]events.TenantPosition, len(indexes))
	for n, i := range indexes {
		positions[n] = events.TenantPosition{Source: k.entries[i].source, Digest: k.entries[i].digest}
	}
	read, err := k.view.Read(ctx, positions, true)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(read, func(e events.Event) bool { return e.Sequence == 0 }) {
		k.service.forget(k.tenantID)
		return nil, errHistoryDiffers
	}
	if err := k.service.log.OpenBatch(ctx, read); err != nil {
		return nil, err
	}
	return read, nil
}

// visit reads every entry that wanted selects and passes it on in order.
func (k *knownHistory) visit(ctx context.Context, wanted func(int) bool, fn func(events.Event)) error {
	var batch []int
	flush := func() error {
		read, err := k.fetch(ctx, batch)
		if err != nil {
			return err
		}
		for _, e := range read {
			fn(e)
		}
		batch = batch[:0]
		return nil
	}
	for i := range k.entries {
		if !wanted(i) {
			continue
		}
		if batch = append(batch, i); len(batch) == historyChunk {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if len(batch) == 0 {
		return nil
	}
	return flush()
}

// record builds the record of entry i from its event, which fetch has checked
// against the remembered digest.
func (k *knownHistory) record(i int, e events.Event) (Record, events.Event, error) {
	return auditRecord(e, k.redactor, k.ordinal(i), k.ordinal(i) > k.through)
}

// verify checks that a record to be returned is the one whose chain head is
// remembered.
func (k *knownHistory) verify(i int, record Record) error {
	next, err := link(k.prior(i), record)
	if err != nil {
		return err
	}
	if next != hex.EncodeToString(k.entries[i].head[:]) {
		k.service.forget(k.tenantID)
		return fmt.Errorf("%w (record %d)", errHistoryDiffers, record.Sequence)
	}
	return nil
}

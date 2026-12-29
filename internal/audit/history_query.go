// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"time"

	"trstctl.com/trstctl/internal/events"
)

// hashFieldSize is what a full-chain hash adds to a record's JSON.
const hashFieldSize = len(`,"hash":""`) + 64

// selected is one record of a result. A question by time or type chooses its
// entries first and reads them afterwards; record is nil until then.
type selected struct {
	index  int
	size   int
	record *Record
	view   *ReadableEvent
}

// selection applies a query's result limits to the matches in order.
type selection struct {
	q     Query
	rows  []selected
	bytes int
	start int // the oldest row of a full latest window
}

// add takes the next match and reports whether no later one can change the result.
func (s *selection) add(row selected) (bool, error) {
	if s.q.Limit > 0 && len(s.rows) == s.q.Limit {
		if !s.q.Latest {
			return true, nil
		}
		s.bytes -= s.rows[s.start].size
		s.rows[s.start] = row
		s.start = (s.start + 1) % s.q.Limit
	} else {
		if s.q.MaxRecords > 0 && len(s.rows) >= s.q.MaxRecords {
			return false, ErrAuditResultTooLarge
		}
		s.rows = append(s.rows, row)
	}
	s.bytes += row.size
	if s.q.MaxBytes > 0 && s.bytes > s.q.MaxBytes {
		return false, ErrAuditResultTooLarge
	}
	return s.q.Limit > 0 && !s.q.Latest && len(s.rows) == s.q.Limit, nil
}

func (s *selection) ordered() []selected {
	return append(append([]selected(nil), s.rows[s.start:]...), s.rows[:s.start]...)
}

// answer is the body of every search: it selects from what is remembered, and
// reads only what it returns or has to look into.
func (s *Service) answer(ctx context.Context, q Query, scope *auditToolScope, views map[uint64]ReadableEvent) ([]Record, string, ArchivedPrefix, error) {
	var (
		seed   string
		prefix ArchivedPrefix
		out    []Record
	)
	err := s.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		known, err := s.remember(readCtx, q.TenantID)
		if err != nil {
			return err
		}
		seed = known.seed
		if known.base > 0 {
			prefix = ArchivedPrefix{RecordCount: known.base, ChainHead: known.seed}
		}
		if err := known.observe(readCtx, q, scope); err != nil {
			return err
		}
		rows, err := known.selectRows(readCtx, q, scope, views != nil)
		if err != nil {
			return err
		}
		if err := known.materialize(readCtx, q, rows, views != nil); err != nil {
			return err
		}
		out = make([]Record, len(rows))
		for i, row := range rows {
			if err := known.verify(row.index, *row.record); err != nil {
				return err
			}
			out[i] = *row.record
			if row.view != nil {
				views[row.record.Sequence] = *row.view
			}
		}
		// An unbroken run selected without a content filter keeps the hashes
		// it has in the tenant's full chain: its seed is the chain head just
		// before its first record, so an anchor taken over the full chain can be
		// re-checked inside it (FullChain). Any other selection is a chain of
		// its own, seeded from the archived prefix.
		follow := !q.ContentFiltered()
		if follow && Contiguous(out) {
			seed = known.prior(rows[0].index)
		}
		// A part after the last record (the log ends at an exact multiple of the part limit)
		// continues the chain from the head at that position.
		if follow && len(out) == 0 && q.AfterSequence > 0 {
			if head := known.head(); head.Head != "" {
				seed = head.Head
			}
		}
		return known.view.Check(readCtx)
	})
	if err != nil {
		return nil, "", ArchivedPrefix{}, err
	}
	// Hash-link the returned records (R2.1) from the seed chosen above, so a later
	// tampering of any record is detectable by VerifyChain. Records that were
	// asked for with their full-chain hashes already carry them.
	if q.ChainFrom != "" && q.ContentFiltered() {
		seed = q.ChainFrom
	}
	if !q.FullChainHashes || !q.ContentFiltered() {
		SealFrom(seed, out)
	}
	return out, seed, prefix, nil
}

// observe lets a tool selection learn which objects belong to the tool, from the
// whole retained history up to the requested point in time.
func (k *knownHistory) observe(ctx context.Context, q Query, scope *auditToolScope) error {
	if scope == nil {
		return nil
	}
	return k.visit(ctx, func(i int) bool {
		return scope.observes(k.typeOf(i)) &&
			(q.AsOfSequence == 0 || uint64(i)+1 <= q.AsOfSequence) && // #nosec G115 -- a slice index (CWE-190)
			(q.Until.IsZero() || !k.timeOf(i).After(q.Until))
	}, func(e events.Event) {
		if e.TenantID == q.TenantID {
			scope.observe(e)
		}
	})
}

// typeChoice is what a query decides about every record of one type.
type typeChoice struct {
	possible, look bool
}

func (k *knownHistory) typeChoices(q Query, scope *auditToolScope) []typeChoice {
	byType := q
	byType.TenantID, byType.AfterSequence, byType.AsOfSequence = "", 0, 0
	byType.Since, byType.Until = time.Time{}, time.Time{}
	content := q.Contains != "" || len(q.ContainsAny) > 0 || len(q.AnyEventIDs) > 0 || q.About != nil
	byType.Contains, byType.ContainsAny, byType.AnyEventIDs, byType.About = "", nil, nil, nil
	choices := make([]typeChoice, len(k.types))
	for i, eventType := range k.types {
		match := scope.typeMatch(eventType)
		choices[i] = typeChoice{
			possible: match != toolNever && byType.matches(events.Event{Type: eventType}, 1),
			look:     content || match == toolByData,
		}
	}
	return choices
}

// selectRows walks the remembered entries in order. It reads only those whose
// match depends on what they say.
func (k *knownHistory) selectRows(ctx context.Context, q Query, scope *auditToolScope, withViews bool) ([]selected, error) {
	choices := k.typeChoices(q, scope)
	keepHashes := q.FullChainHashes && q.ContentFiltered()
	picked := &selection{q: q}
	var waiting []int // entries to look into
	long := false
	defer func() {
		if long {
			<-k.service.history.scans
		}
	}()
	look := func() (bool, error) {
		if len(waiting) == 0 {
			return false, nil
		}
		if !long && len(waiting) == historyChunk {
			if err := acquire(ctx, k.service.history.scans); err != nil {
				return false, err
			}
			long = true
		}
		read, err := k.fetch(ctx, waiting)
		if err != nil {
			return false, err
		}
		// The matching is done side by side; the limits take the matches in order.
		matches := make([]*selected, len(read))
		if err := events.InParallel(len(read), func(n int) error {
			i, e := waiting[n], read[n]
			record, redacted, err := k.record(i, e)
			if err != nil || !scope.matches(redacted) || !q.matches(redacted, record.Sequence) {
				return err
			}
			if keepHashes {
				record.Hash = hex.EncodeToString(k.entries[i].head[:])
			}
			row := selected{index: i, record: &record}
			wire, err := json.Marshal(record)
			if err != nil {
				return err
			}
			row.size = len(wire)
			if withViews && e.Protection != nil {
				view := readableEvent(record, redacted, e.SensitiveErased)
				wire, err := json.Marshal(view)
				if err != nil {
					return err
				}
				row.view, row.size = &view, row.size+len(wire)
			}
			matches[n] = &row
			return nil
		}); err != nil {
			return false, err
		}
		for _, row := range matches {
			if row == nil {
				continue
			}
			if done, err := picked.add(*row); done || err != nil {
				return done, err
			}
		}
		waiting = waiting[:0]
		return false, nil
	}
	for i := k.first; i < len(k.entries); i++ {
		if i%historyChunk == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		entry := &k.entries[i]
		choice := choices[entry.typ]
		ordinal := k.ordinal(i)
		if !choice.possible || (q.AfterSequence != 0 && ordinal <= q.AfterSequence) ||
			(q.AsOfSequence != 0 && ordinal > q.AsOfSequence) ||
			(!q.Since.IsZero() && k.timeOf(i).Before(q.Since)) || (!q.Until.IsZero() && k.timeOf(i).After(q.Until)) {
			continue
		}
		if choice.look {
			waiting = append(waiting, i)
			// A short window of the oldest matches needs few reads.
			if len(waiting) < historyChunk && (q.Latest || q.Limit == 0 || len(waiting) < 4*q.Limit) {
				continue
			}
			done, err := look()
			if err != nil {
				return nil, err
			}
			if done {
				return picked.ordered(), nil
			}
			continue
		}
		// This match does not depend on content: what waits before it goes first.
		done, err := look()
		if err != nil {
			return nil, err
		}
		if done {
			return picked.ordered(), nil
		}
		size := int(entry.recordSize)
		if keepHashes {
			size += hashFieldSize
		}
		if withViews && entry.key >= 0 {
			if k.destroyed[entry.key] {
				size += int(entry.erasedSize)
			} else {
				size += int(entry.viewSize)
			}
		}
		if done, err = picked.add(selected{index: i, size: size}); err != nil {
			return nil, err
		} else if done {
			return picked.ordered(), nil
		}
	}
	if _, err := look(); err != nil {
		return nil, err
	}
	return picked.ordered(), nil
}

// materialize reads the chosen entries that were not looked into.
func (k *knownHistory) materialize(ctx context.Context, q Query, rows []selected, withViews bool) error {
	var missing, at []int
	for n, row := range rows {
		if row.record == nil {
			missing, at = append(missing, row.index), append(at, n)
		}
	}
	keepHashes := q.FullChainHashes && q.ContentFiltered()
	for start := 0; start < len(missing); start += historyChunk {
		end := min(start+historyChunk, len(missing))
		read, err := k.fetch(ctx, missing[start:end])
		if err != nil {
			return err
		}
		for n, e := range read {
			i, row := missing[start+n], &rows[at[start+n]]
			record, redacted, err := k.record(i, e)
			if err != nil {
				return err
			}
			if keepHashes {
				record.Hash = hex.EncodeToString(k.entries[i].head[:])
			}
			row.record = &record
			if withViews && e.Protection != nil {
				view := readableEvent(record, redacted, e.SensitiveErased)
				row.view = &view
			}
		}
	}
	return nil
}

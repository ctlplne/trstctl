// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/eventprotect"
)

// TenantView is one finite cut of a tenant's history in one source generation,
// for a reader that remembers what it has already inspected. It is what
// ReplayTenantThrough does in separate steps: list the index, read the source
// entries it names, open the protected ones.
type TenantView struct {
	log           *Log
	tenantID      string
	through       uint64
	state         schedulerSafetyState
	epoch         string
	source, index jetstream.Stream
}

// TenantStamp identifies the history that remembered facts were read from.
type TenantStamp struct {
	state schedulerSafetyState
	epoch string
}

// TenantPosition names one indexed source entry and the digest of its bytes.
type TenantPosition struct {
	Index  uint64
	Source uint64
	Digest [32]byte
}

const (
	tenantViewWorkers = 4
	tenantViewKeyHold = 256
)

// OpenTenantView brings the tenant index up to through and pins what it reads.
// Call it inside WithHistoryRead and use that context for the view.
func (l *Log) OpenTenantView(ctx context.Context, tenantID string, through uint64) (*TenantView, error) {
	if l == nil || tenantID == "" {
		return nil, errors.New("events: tenant view requires a log and a tenant")
	}
	name, source, head, err := l.resolveReplayStream(ctx)
	if err != nil {
		return nil, err
	}
	if through > head {
		return nil, errors.New("events: tenant replay cut is beyond source head")
	}
	state, err := l.schedulerSafetySnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if state.Name != name || state.LastSequence < through {
		return nil, ErrGenerationChanged
	}
	index, epoch, covered, err := l.coverTenantIndex(ctx, source, state, through)
	if err != nil {
		return nil, err
	}
	if covered < through {
		return nil, fmt.Errorf("%w: covered %d of %d", ErrTenantIndexBehind, covered, through)
	}
	if l.rejectLegacySchedulerRuns.Load() {
		if err := l.preflightLegacySchedulerHistory(ctx, source, through); err != nil {
			return nil, err
		}
	}
	info, err := cachedInfoForResolvedStream(index)
	if err != nil {
		return nil, err
	}
	return &TenantView{log: l, tenantID: normalizedTenantScope(tenantID), through: through, state: state,
		epoch: epoch, source: source, index: l.retainedTransport(index, info)}, nil
}

// coverTenantIndex advances the index by at most two request budgets, as the two
// passes of one audit question did.
func (l *Log) coverTenantIndex(ctx context.Context, source jetstream.Stream, state schedulerSafetyState,
	through uint64) (jetstream.Stream, string, uint64, error) {
	l.tenantIndexMu.Lock()
	defer l.tenantIndexMu.Unlock()
	index, epoch, err := l.tenantIndexFor(ctx, state)
	if err != nil {
		return nil, "", 0, err
	}
	covered, _, _, err := tenantIndexHead(ctx, index)
	for pass := 0; err == nil && covered < through && pass < 2; pass++ {
		if _, err = l.indexTenantEventsThrough(ctx, source, state, min(through, covered+tenantIndexReadLimit)); err == nil {
			covered, _, _, err = tenantIndexHead(ctx, index)
		}
	}
	return index, epoch, covered, err
}

// Stamp identifies the history this view reads.
func (v *TenantView) Stamp() TenantStamp { return TenantStamp{state: v.state, epoch: v.epoch} }

// Extends reports whether everything read under old is still there unchanged: the
// same generation, only appended to.
func (v *TenantView) Extends(old TenantStamp) bool {
	return old.epoch == v.epoch && appendOnlySince(old.state, v.state)
}

// Check refuses a read whose generation changed underneath it.
func (v *TenantView) Check(ctx context.Context) error {
	current, err := v.log.schedulerSafetySnapshot(ctx)
	if err != nil {
		return err
	}
	if !appendOnlySince(v.state, current) || eventIDSourceEpoch(current) != v.epoch {
		return ErrGenerationChanged
	}
	return nil
}

// Positions visits, in source order and in pages, the tenant's index entries
// after index position after and within the view's cut.
func (v *TenantView) Positions(ctx context.Context, after uint64, visit func([]TenantPosition) error) error {
	return v.positions(ctx, tenantIndexEventSubject(v.epoch, v.tenantID), after, visit)
}

// PositionsOfType is Positions for the entries of one event type only.
func (v *TenantView) PositionsOfType(ctx context.Context, eventType string, after uint64, visit func([]TenantPosition) error) error {
	return v.positions(ctx, tenantIndexTypedEventSubject(v.epoch, v.tenantID, eventType), after, visit)
}

func (v *TenantView) positions(ctx context.Context, subject string, after uint64, visit func([]TenantPosition) error) error {
	lastSource := uint64(0)
	for next := after + 1; ; {
		if err := ctx.Err(); err != nil {
			return err
		}
		var page []*jetstream.RawStreamMsg
		var complete bool
		var err error
		if batched, ok := v.index.(retainedBatchStream); ok {
			page, complete, err = batched.readSubjectPage(ctx, subject, next, retainedBatchMessages)
		} else {
			var raw *jetstream.RawStreamMsg
			raw, err = v.index.GetMsg(ctx, next, jetstream.WithGetMsgSubject(subject))
			if errors.Is(err, jetstream.ErrMsgNotFound) {
				err, complete = nil, true
			} else if err == nil {
				page = []*jetstream.RawStreamMsg{raw}
			}
		}
		if err != nil {
			return err
		}
		positions := make([]TenantPosition, 0, len(page))
		for _, raw := range page {
			entry, err := decodeTenantIndexEntry(raw)
			if err != nil {
				return err
			}
			if entry.SourceSequence <= lastSource {
				return errors.New("events: tenant projection source order regressed")
			}
			lastSource = entry.SourceSequence
			if entry.SourceSequence > v.through {
				complete = true
				break
			}
			position := TenantPosition{Index: raw.Sequence, Source: entry.SourceSequence}
			if n, err := hex.Decode(position.Digest[:], []byte(entry.Digest)); err != nil || n != len(position.Digest) {
				return errors.New("events: malformed tenant projection entry")
			}
			positions = append(positions, position)
			next = raw.Sequence + 1
		}
		if len(positions) > 0 {
			if err := visit(positions); err != nil {
				return err
			}
		}
		if complete || len(page) == 0 {
			return nil
		}
	}
}

// Read returns the source events at positions, which must be in source order,
// each checked against the index digest and still sealed where protected. An
// entry that retention removed is returned with Sequence 0. proven says the
// caller authenticated and positioned these exact digests before; otherwise both
// are checked here.
func (v *TenantView) Read(ctx context.Context, positions []TenantPosition, proven bool) ([]Event, error) {
	raws, err := v.rawEntries(ctx, positions)
	if err != nil {
		return nil, err
	}
	out := make([]Event, len(positions))
	decodeAll := func(verify func(body, tag []byte) error) error {
		return InParallel(len(positions), func(i int) error {
			raw := raws[i]
			if raw == nil {
				return nil
			}
			if crypto.SHA256Hex(raw.Data) != hex.EncodeToString(positions[i].Digest[:]) {
				return errors.New("events: tenant projection differs from retained source")
			}
			if verify != nil {
				if err := authenticateStoredWith(raw.Data, positions[i].Source, verify); err != nil {
					return err
				}
			}
			event, err := decodeStored(raw.Data, positions[i].Source)
			if err != nil {
				return err
			}
			if normalizedTenantScope(event.TenantID) != v.tenantID {
				return errors.New("events: tenant projection selected a different tenant")
			}
			out[i] = event
			return nil
		})
	}
	if proven || v.log.eventAuth == nil {
		err = decodeAll(nil)
	} else {
		err = v.log.eventAuth.WithVerifier(decodeAll)
	}
	if err != nil {
		return nil, err
	}
	if proven {
		return out, nil
	}
	present := make([]Event, 0, len(out))
	for _, event := range out {
		if event.Sequence != 0 {
			present = append(present, event)
		}
	}
	for start := 0; start < len(present); start += maxPositionWindow {
		if err := v.log.verifyAuthenticatedPositions(ctx, present[start:min(start+maxPositionWindow, len(present))]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// rawEntries reads a dense run as one range and a sparse one entry by entry.
func (v *TenantView) rawEntries(ctx context.Context, positions []TenantPosition) ([]*jetstream.RawStreamMsg, error) {
	raws := make([]*jetstream.RawStreamMsg, len(positions))
	if len(positions) == 0 {
		return raws, nil
	}
	first, last := positions[0].Source, positions[len(positions)-1].Source
	if last-first < uint64(len(positions))*16 {
		next := 0
		err := readRetainedThrough(ctx, v.source, first, last, func(raw *jetstream.RawStreamMsg) error {
			for next < len(positions) && positions[next].Source < raw.Sequence {
				next++
			}
			if next < len(positions) && positions[next].Source == raw.Sequence {
				raws[next] = raw
				next++
			}
			return nil
		})
		return raws, err
	}
	err := InParallel(len(positions), func(i int) error {
		raw, err := v.source.GetMsg(ctx, positions[i].Source)
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			return nil
		}
		raws[i] = raw
		return err
	})
	return raws, err
}

// InParallel runs work for 0..n-1 on a few goroutines and returns the error of
// the lowest index that failed. Readers of a long history use it, so that they
// take a bounded share of the processors.
func InParallel(n int, work func(int) error) error {
	workers := min(tenantViewWorkers, n)
	errs := make([]error, n)
	var wait sync.WaitGroup
	for w := range workers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for i := w; i < n; i += workers {
				errs[i] = work(i)
			}
		}()
	}
	wait.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// OpenBatch opens the protected events among events in place. It borrows each
// key once for a short run of events, so a writer waiting for the tenant's fence
// gets it between runs.
func (l *Log) OpenBatch(ctx context.Context, events []Event) error {
	byKey := map[eventprotect.KeyRef][]int{}
	var order []eventprotect.KeyRef
	for i, event := range events {
		if event.Protection == nil {
			continue
		}
		ref := eventprotect.KeyRef{TenantID: event.TenantID, ID: event.Protection.KeyID}
		if byKey[ref] == nil {
			order = append(order, ref)
		}
		byKey[ref] = append(byKey[ref], i)
	}
	for _, ref := range order {
		rows := byKey[ref]
		for start := 0; start < len(rows); start += tenantViewKeyHold {
			run := rows[start:min(start+tenantViewKeyHold, len(rows))]
			if err := l.openRun(ctx, ref, events, run); err != nil {
				return err
			}
		}
	}
	return nil
}

func (l *Log) openRun(ctx context.Context, ref eventprotect.KeyRef, events []Event, rows []int) error {
	// The policy digest belongs to the type, not to the event: compute each once.
	type schema struct {
		eventType string
		version   int
	}
	digests := map[schema]string{}
	for _, row := range rows {
		key := schema{events[row].Type, events[row].SchemaVersion}
		if _, found := digests[key]; found {
			continue
		}
		digest, err := PrivacyEventPolicyDigest(key.eventType, key.version)
		if err != nil {
			return err
		}
		digests[key] = digest
	}
	opened := make([]eventprotect.Payload, len(rows))
	erased, err := l.borrowEventKey(ctx, ref, func(key seal.KeyWrapper) error {
		return InParallel(len(rows), func(i int) error {
			event := events[rows[i]]
			secret.Wipe(opened[i].Data)
			var err error
			opened[i], err = eventprotect.Open(key, protectionContext(event), digests[schema{event.Type, event.SchemaVersion}], *event.Protection)
			return err
		})
	})
	if err != nil {
		for _, payload := range opened {
			secret.Wipe(payload.Data)
		}
		return err
	}
	for i, row := range rows {
		if erased {
			events[row].Data, events[row].Actor, events[row].SensitiveErased = nil, nil, true
			continue
		}
		events[row].Data, events[row].Actor = opened[i].Data, opened[i].Actor
	}
	return nil
}

// CheckEventKey proves that the custodian still answers for a key that events
// of this history use. A destroyed key is not a failure: its events are erased.
func (l *Log) CheckEventKey(ctx context.Context, tenantID, keyID string) (bool, error) {
	return l.borrowEventKey(ctx, eventprotect.KeyRef{TenantID: tenantID, ID: keyID}, func(seal.KeyWrapper) error { return nil })
}

// borrowEventKey waits out a writer's hold on the tenant fence, as opening one
// event does.
func (l *Log) borrowEventKey(ctx context.Context, ref eventprotect.KeyRef, use func(seal.KeyWrapper) error) (bool, error) {
	if l.eventProtection == nil || l.eventProtection.Keys == nil {
		return false, ErrEventProtectionUnavailable
	}
	deadline := time.Now().Add(openProtectedBusyBudget)
	for {
		err := l.eventProtection.Keys.WithKey(ctx, ref, use)
		if errors.Is(err, eventprotect.ErrDestroyed) {
			return true, nil
		}
		if err == nil || !errors.Is(err, eventprotect.ErrTenantAdmissionInUse) {
			return false, err
		}
		if !time.Now().Before(deadline) {
			return false, fmt.Errorf("events: tenant event protection stayed busy for %s: %w", openProtectedBusyBudget, err)
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false, context.Cause(ctx)
		case <-timer.C:
		}
	}
}

// HistoryStamp identifies the retained history that a reader of the whole
// installation remembered facts from.
type HistoryStamp struct {
	state schedulerSafetyState
}

// HistoryStamp names the history as it stands now. Take it before reading what
// is to be remembered.
func (l *Log) HistoryStamp(ctx context.Context) (HistoryStamp, error) {
	state, err := l.schedulerSafetySnapshot(ctx)
	if err != nil {
		return HistoryStamp{}, err
	}
	return HistoryStamp{state: state}, nil
}

// Extends reports whether everything read under old is still there unchanged: the
// same generation, only appended to.
func (s HistoryStamp) Extends(old HistoryStamp) bool {
	return appendOnlySince(old.state, s.state) && eventIDSourceEpoch(old.state) == eventIDSourceEpoch(s.state)
}

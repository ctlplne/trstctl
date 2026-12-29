// SPDX-License-Identifier: BUSL-1.1

package audit

// This file keeps the algorithm that reads the whole history for every question,
// exactly as it was, as the reference that the remembering one is compared with.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/schedulerhistory"
)

func (s *Service) referenceSearch(ctx context.Context, q Query, views map[uint64]ReadableEvent) ([]Record, string, ArchivedPrefix, error) {
	// Fail closed on a missing tenant scope (TENANT-003): the audit log is
	// cross-tenant, and matches() only filters when TenantID is set, so an empty
	// TenantID would leak every tenant's records. Reject it — a missing scope is an
	// error, not "all tenants". Export and VerifyChain route through here, so all
	// three query surfaces are covered by this one check.
	if q.TenantID == "" {
		return nil, "", ArchivedPrefix{}, ErrMissingTenant
	}
	if q.MaxRecords > 0 && q.Limit > q.MaxRecords {
		return nil, "", ArchivedPrefix{}, ErrAuditResultTooLarge
	}
	toolScope, err := newAuditToolScope(q.Tool)
	if err != nil {
		return nil, "", ArchivedPrefix{}, err
	}
	var (
		seed   string
		prefix ArchivedPrefix
		out    []Record
	)
	err = s.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := s.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		// The retention checkpoint is only a query floor, not permission to skip
		// safety inspection. Scan the complete retained tenant prefix first, on the
		// same pinned generation as the eventual filtered result.
		var scopeOrdinal uint64
		if err := s.log.ReplayTenantThrough(readCtx, q.TenantID, 1, head, func(e events.Event) error {
			if e.TenantID != q.TenantID {
				return nil
			}
			scopeOrdinal++
			unsafe, inspectErr := schedulerhistory.RequiresSanitation(e.Type, e.SchemaVersion, e.Data)
			if inspectErr != nil || unsafe {
				return schedulerhistory.ErrSanitationRequired
			}
			// Safety inspection above still covers the entire retained history.
			// Classification, however, must not learn an object's tool from a
			// record newer than the operator's requested point in time.
			if (q.AsOfSequence == 0 || scopeOrdinal <= q.AsOfSequence) && (q.Until.IsZero() || !e.Time.After(q.Until)) {
				toolScope.observe(e)
			}
			return nil
		}); err != nil {
			return err
		}

		from, chainSeed, tenantOrdinal, err := s.searchSeed(readCtx, q.TenantID)
		if err != nil {
			return err
		}
		seed = chainSeed
		if tenantOrdinal > 0 {
			prefix = ArchivedPrefix{RecordCount: tenantOrdinal, ChainHead: chainSeed}
		}
		redactor, err := s.redactor(readCtx, q.TenantID)
		if err != nil {
			return err
		}
		// A selection by time or sequence alone follows the tenant's full chain
		// through every record while replaying; a selection by content is a
		// chain of its own from the archived prefix.
		follow := !q.ContentFiltered()
		// keepHashes: a content-filtered result whose records still carry their
		// full-chain hashes. The chain is followed through every record, as for
		// an unfiltered read, and each selected record is stamped as it passes.
		keepHashes := q.FullChainHashes && q.ContentFiltered()
		tenantHead := chainSeed
		through, err := s.referenceThrough(readCtx, q.TenantID, head)
		if err != nil {
			return err
		}
		var before []string
		var sizes []int
		var selectedBytes, ringStart int
		out = []Record{}
		if err := s.log.ReplayTenantThrough(readCtx, q.TenantID, from, head, func(e events.Event) error {
			if e.TenantID != q.TenantID { // AN-1: tenant floor before any public cursor advances.
				return nil
			}
			tenantOrdinal++
			record, redacted, err := auditRecord(e, redactor, tenantOrdinal, tenantOrdinal > through)
			if err != nil {
				return err
			}
			prior := tenantHead
			if follow || keepHashes {
				next, err := link(prior, record)
				if err != nil {
					return err
				}
				tenantHead = next
				if keepHashes {
					record.Hash = next
				}
			}
			if !toolScope.matches(redacted) || !q.matches(redacted, tenantOrdinal) {
				return nil
			}
			if q.Limit > 0 && len(out) == q.Limit && !q.Latest {
				return nil
			}
			recordJSON, err := json.Marshal(record)
			if err != nil {
				return err
			}
			size := len(recordJSON)
			var view ReadableEvent
			selectedView := views != nil && e.Protection != nil
			if selectedView {
				view = ReadableEvent{Sequence: record.Sequence, ID: record.ID, Data: append(json.RawMessage(nil), redacted.Data...), Actor: redacted.Actor, SensitiveErased: e.SensitiveErased}
				viewJSON, err := json.Marshal(view)
				if err != nil {
					return err
				}
				size += len(viewJSON)
			}
			if q.Limit > 0 && len(out) == q.Limit {
				selectedBytes -= sizes[ringStart]
				if views != nil {
					delete(views, out[ringStart].Sequence)
				}
				out[ringStart] = record
				sizes[ringStart] = size
				if follow {
					before[ringStart] = prior
				}
				ringStart = (ringStart + 1) % q.Limit
			} else {
				if q.MaxRecords > 0 && len(out) >= q.MaxRecords {
					return ErrAuditResultTooLarge
				}
				out = append(out, record)
				sizes = append(sizes, size)
				if follow {
					before = append(before, prior)
				}
			}
			selectedBytes += size
			if q.MaxBytes > 0 && selectedBytes > q.MaxBytes {
				return ErrAuditResultTooLarge
			}
			if selectedView {
				views[record.Sequence] = view
			}
			return nil
		}); err != nil {
			return err
		}
		if ringStart > 0 {
			ordered := make([]Record, len(out))
			copy(ordered, out[ringStart:])
			copy(ordered[len(out)-ringStart:], out[:ringStart])
			out = ordered
			if follow {
				orderedBefore := make([]string, len(before))
				copy(orderedBefore, before[ringStart:])
				copy(orderedBefore[len(before)-ringStart:], before[:ringStart])
				before = orderedBefore
			}
		}
		// An unbroken run selected without a content filter keeps the hashes
		// it has in the tenant's full chain: its seed is the chain head just
		// before its first record, so an anchor taken over the full chain can be
		// re-checked inside it (FullChain). Any other selection is a chain of
		// its own, seeded from the archived prefix.
		if follow && Contiguous(out) {
			seed = before[0]
		}
		// A part after the last record (the log ends at an exact multiple of the part limit)
		// continues the chain from the head at that position.
		if follow && len(out) == 0 && q.AfterSequence > 0 {
			seed = tenantHead
		}
		return nil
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

// chainPosition follows the tenant's chain from the archived prefix through the
// record at tenant-local ordinal through (or the newest record when through is
// zero), without holding the records.
func (s *Service) referenceChainPosition(ctx context.Context, tenantID string, from, head uint64, seed string, base uint64, redactor privacy.Redactor, through uint64) (ChainPosition, error) {
	position := ChainPosition{Sequence: base, Head: seed}
	errReached := errors.New("audit: chain position reached")
	all, err := s.log.LastSequence(ctx)
	if err != nil {
		return position, err
	}
	covered, err := s.referenceThrough(ctx, tenantID, all)
	if err != nil {
		return position, err
	}
	err = s.log.ReplayTenantThrough(ctx, tenantID, from, head, func(e events.Event) error {
		if e.TenantID != tenantID {
			return nil
		}
		if through != 0 && position.Sequence >= through {
			return errReached
		}
		record, _, err := auditRecord(e, redactor, position.Sequence+1, position.Sequence+1 > covered)
		if err != nil {
			return err
		}
		next, err := link(position.Head, record)
		if err != nil {
			return err
		}
		position = ChainPosition{Sequence: record.Sequence, Head: next, Time: record.Time, Type: record.Type}
		return nil
	})
	if errors.Is(err, errReached) {
		err = nil
	}
	return position, err
}

// ChainHead returns the head of the tenant's full audit chain — every record
// from the archived prefix through the newest, redacted as an export would show
// it — without holding the records. It is what a periodic anchor timestamps
// (EventTypeAnchored), and it equals the last hash of an unfiltered export taken
// on the same history. A history that an export would refuse is refused here
// too. An empty tenant reports Sequence 0 and no head.
func (s *Service) referenceChainHead(ctx context.Context, tenantID string) (ChainPosition, error) {
	if tenantID == "" {
		return ChainPosition{}, ErrMissingTenant
	}
	var position ChainPosition
	err := s.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := s.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		if err := s.log.ReplayTenantThrough(readCtx, tenantID, 1, head, func(e events.Event) error {
			if e.TenantID != tenantID {
				return nil
			}
			unsafe, inspectErr := schedulerhistory.RequiresSanitation(e.Type, e.SchemaVersion, e.Data)
			if inspectErr != nil || unsafe {
				return schedulerhistory.ErrSanitationRequired
			}
			return nil
		}); err != nil {
			return err
		}
		from, seed, base, err := s.searchSeed(readCtx, tenantID)
		if err != nil {
			return err
		}
		redactor, err := s.redactor(readCtx, tenantID)
		if err != nil {
			return err
		}
		position, err = s.referenceChainPosition(readCtx, tenantID, from, head, seed, base, redactor, 0)
		return err
	})
	return position, err
}

// referenceThrough is the boundary of the recorded form, found the long way.
func (s *Service) referenceThrough(ctx context.Context, tenantID string, head uint64) (uint64, error) {
	var through uint64
	err := s.log.ReplayTenantThrough(ctx, tenantID, 1, head, func(e events.Event) error {
		if e.TenantID != tenantID || e.Type != anchoredEventType || strings.HasPrefix(e.ID, AnchorEventIDPrefix) {
			return nil
		}
		var payload struct {
			Through uint64 `json:"through_sequence"`
		}
		if json.Unmarshal(e.Data, &payload) != nil || payload.Through == 0 {
			payload.Through = ^uint64(0)
		}
		through = max(through, payload.Through)
		return nil
	})
	return through, err
}

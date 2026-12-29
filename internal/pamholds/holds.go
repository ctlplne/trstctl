// SPDX-License-Identifier: BUSL-1.1

// Package pamholds keeps the legal holds on session recordings as rows: who
// keeps the recording, why, since when and, for a case, which case. A recording
// is held while one row is left, so nobody ends what somebody else relies on.
//
// The recording's own hold flag stays in step through the event that releases
// before rows already read, so an older program keeps the recording too.
package pamholds

import (
	"context"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// CaseReason is what the recording shows for a hold of a case. It names nothing
// of the case, because whoever held the session may read it.
const CaseReason = "Preserved"

// Book places and ends holds. The caller holds the recording's lock.
type Book struct {
	Store *store.Store
	// Record appends one event and applies it.
	Record func(ctx context.Context, tenantID, eventType string, payload any) error
	Now    func() time.Time
}

func (b Book) now() time.Time {
	if b.Now != nil {
		return b.Now().UTC().Truncate(time.Millisecond)
	}
	return time.Now().UTC().Truncate(time.Millisecond)
}

// Holds lists what keeps a recording. A hold from before holds were rows reads
// as one older hold, which belongs to no case and to no person.
func (b Book) Holds(ctx context.Context, rec store.PAMRecording) ([]store.PAMRecordingHold, error) {
	rows, err := b.Store.ListPAMRecordingHolds(ctx, rec.TenantID, rec.SessionID)
	if err != nil || len(rows) > 0 || !rec.LegalHold {
		return rows, err
	}
	return []store.PAMRecordingHold{{TenantID: rec.TenantID, SessionID: rec.SessionID, Reason: rec.LegalHoldReason}}, nil
}

// Place adds the hold of one case (caseID) or of one person (subject). Placing
// the same hold again changes its reason.
func (b Book) Place(ctx context.Context, rec store.PAMRecording, actor, caseID, subject, reason string) error {
	reason = strings.TrimSpace(reason)
	if caseID != "" {
		subject, reason = "", CaseReason
	}
	rows, err := b.Store.ListPAMRecordingHolds(ctx, rec.TenantID, rec.SessionID)
	if err != nil {
		return err
	}
	// The flag comes first: a stop between the two leaves the recording held.
	switch {
	case !rec.LegalHold, caseID == "" && rec.LegalHoldReason != reason:
		if rec.LegalHold && len(rows) == 0 {
			if err := b.add(ctx, rec, "", "", "", rec.LegalHoldReason); err != nil {
				return err
			}
		}
		if err := b.flag(ctx, rec, actor, true, reason); err != nil {
			return err
		}
	case len(rows) == 0 && rec.LegalHoldReason != reason:
		if err := b.add(ctx, rec, "", "", "", rec.LegalHoldReason); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(rows, func(h store.PAMRecordingHold) bool {
		return h.CaseID == caseID && h.Subject == subject && h.Reason == reason
	}) {
		return nil
	}
	return b.add(ctx, rec, actor, caseID, subject, reason)
}

// Remove ends the holds that ends chooses and reports how many stay.
func (b Book) Remove(ctx context.Context, rec store.PAMRecording, actor string, ends func(store.PAMRecordingHold) bool) (int, error) {
	rows, err := b.Holds(ctx, rec)
	if err != nil {
		return 0, err
	}
	var left []store.PAMRecordingHold
	removed := false
	for _, h := range rows {
		if !ends(h) {
			left = append(left, h)
			continue
		}
		removed = true
		if h.PlacedAt.IsZero() {
			continue // an older hold has no row: the flag below is all of it
		}
		if err := b.Record(ctx, rec.TenantID, projections.EventPAMRecordingHoldRemoved, projections.PAMRecordingHoldRemoved{
			ID: rec.SessionID, CaseID: h.CaseID, Subject: h.Subject, Actor: actor, At: b.now()}); err != nil {
			return 0, err
		}
	}
	switch {
	case !removed || !rec.LegalHold:
	case len(left) == 0:
		return 0, b.flag(ctx, rec, actor, false, "")
	case !slices.ContainsFunc(left, func(h store.PAMRecordingHold) bool { return h.Reason == rec.LegalHoldReason }):
		// The reason that the recording shows was one that just ended.
		return len(left), b.flag(ctx, rec, actor, true, left[0].Reason)
	}
	return len(left), nil
}

func (b Book) add(ctx context.Context, rec store.PAMRecording, actor, caseID, subject, reason string) error {
	return b.Record(ctx, rec.TenantID, projections.EventPAMRecordingHoldAdded, projections.PAMRecordingHoldAdded{
		ID: rec.SessionID, CaseID: caseID, Subject: subject, Reason: reason, Actor: actor, At: b.now()})
}

func (b Book) flag(ctx context.Context, rec store.PAMRecording, actor string, hold bool, reason string) error {
	return b.Record(ctx, rec.TenantID, projections.EventPAMRecordingLegalHold, projections.PAMRecordingLegalHold{
		ID: rec.SessionID, Hold: hold, Reason: reason, Actor: actor, At: b.now()})
}

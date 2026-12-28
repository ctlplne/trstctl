// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/store"
)

// A case preserves a recording with the Core's free legal hold. The hold's
// reason names the case by its ID only, so that it says nothing about people.
const holdMarker = "Privileged access case "

const (
	holdHeld        = "held"
	holdByOther     = "held_by_other"
	holdReleased    = "released"
	holdRemoved     = "removed"
	holdNoRecording = "no_recording"
)

// heldBy lists the sessions whose recording this case wants kept: it placed the
// hold, or found one there already.
func (s *Service) heldBy(ctx context.Context, tenantID, caseID string) (out []string, err error) {
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT session_id::text FROM pam_case_holds WHERE tenant_id = $1 AND case_id = $2 AND state IN ('held', 'held_by_other')
			ORDER BY session_id`, tenantID, caseID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// claimedElsewhere reports whether another case also wants the recording kept.
func (s *Service) claimedElsewhere(ctx context.Context, tenantID, caseID, sessionID string) (claimed bool, err error) {
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_case_holds WHERE tenant_id = $1 AND case_id <> $2
			AND session_id = $3 AND state IN ('held', 'held_by_other'))`, tenantID, caseID, sessionID).Scan(&claimed)
	})
	return claimed, err
}

func (s *Service) recording(ctx context.Context, tenantID, sessionID string) (store.PAMRecording, bool, error) {
	rec, err := s.Store.GetPAMRecording(ctx, tenantID, sessionID)
	if errors.Is(err, store.ErrPAMRecordingNotFound) {
		return store.PAMRecording{}, false, nil
	}
	return rec, err == nil, err
}

func (s *Service) setHold(ctx context.Context, who Caller, caseID, commandID, sessionID, state string) error {
	command := uuid.NewSHA1(idSpace, []byte(commandID+"\x00"+sessionID+"\x00"+state)).String()
	return s.change(ctx, who.Tenant, caseID, command, func(pgx.Tx, *Case) (string, any, error) {
		return EventHoldSet, HoldSet{Head: Head{caseID, command, who.Subject}, SessionID: sessionID, State: state}, nil
	})
}

// Hold places the legal hold on the recordings of the case's sessions, or of
// one of them. Sending it again after a stop in the middle finishes it.
func (s *Service) Hold(ctx context.Context, who Caller, caseID, commandID, sessionID string) (api.PAMCaseHoldList, error) {
	out := api.PAMCaseHoldList{Items: []api.PAMCaseHold{}}
	if err := s.writable(); err != nil {
		return out, err
	}
	if s.Recordings == nil || !s.Recordings.Available() {
		return out, refuseAs(http.StatusServiceUnavailable, "Session recordings are not enabled on this installation, so there is nothing to hold.")
	}
	c, err := s.readAsMember(ctx, who, caseID)
	if err != nil {
		return out, err
	}
	if !c.works(who.Subject) {
		return out, forbid("Only the lead and the investigators of this case change it.")
	}
	if c.State == stateClosed {
		return out, finished(c)
	}
	var sessions []string
	for _, l := range c.active() {
		if sessionID == "" || l.sessionID == sessionID {
			sessions = append(sessions, l.sessionID)
		}
	}
	if len(sessions) == 0 {
		return out, refuse("Link a session to the case first.")
	}
	for _, id := range sessions {
		if !who.Session(id, RightHold) {
			return out, forbid("You do not have the right to hold the recording of session %s. Nothing was changed.", id)
		}
	}
	for _, id := range sessions {
		rec, found, err := s.recording(ctx, who.Tenant, id)
		if err != nil {
			return out, err
		}
		state := holdHeld
		switch {
		case !found:
			state = holdNoRecording
		case rec.Status == "deleted":
			state = holdRemoved
		case rec.LegalHold && !strings.HasPrefix(rec.LegalHoldReason, holdMarker):
			state = holdByOther
		case rec.LegalHold && rec.LegalHoldReason != holdMarker+caseID:
			state = holdByOther
		case !rec.LegalHold:
			if err := s.Recordings.SetLegalHold(ctx, who.Tenant, id, who.Subject, true, holdMarker+caseID); err != nil {
				return out, err
			}
			// Somebody else may have held it in the meantime; say what is true.
			if rec, _, err = s.recording(ctx, who.Tenant, id); err != nil {
				return out, err
			}
			if rec.Status == "deleted" {
				state = holdRemoved
			} else if rec.LegalHoldReason != holdMarker+caseID {
				state = holdByOther
			}
		}
		if err := s.setHold(ctx, who, caseID, commandID, id, state); err != nil {
			return out, err
		}
	}
	return s.Holds(ctx, who, caseID)
}

// release ends this case's claim on the recordings and ends each hold that no
// other case claims and that a case placed. It never ends a person's own hold.
func (s *Service) release(ctx context.Context, who Caller, caseID string, sessions []string) error {
	for _, id := range sessions {
		if !who.Session(id, RightRelease) {
			return forbid("You do not have the right to release the hold on session %s. Nothing was changed.", id)
		}
	}
	for _, id := range sessions {
		claimed, err := s.claimedElsewhere(ctx, who.Tenant, caseID, id)
		if err != nil {
			return err
		}
		rec, found, err := s.recording(ctx, who.Tenant, id)
		if err != nil {
			return err
		}
		if !claimed && found && rec.LegalHold && strings.HasPrefix(rec.LegalHoldReason, holdMarker) {
			if s.Recordings == nil || !s.Recordings.Available() {
				return refuseAs(http.StatusServiceUnavailable, "Session recordings are not enabled on this installation.")
			}
			if err := s.Recordings.SetLegalHold(ctx, who.Tenant, id, who.Subject, false, ""); err != nil {
				return err
			}
		}
		if err := s.setHold(ctx, who, caseID, uuid.NewString(), id, holdReleased); err != nil {
			return err
		}
	}
	return nil
}

// Release ends the case's holds on request.
func (s *Service) Release(ctx context.Context, who Caller, caseID, sessionID string) (api.PAMCaseHoldList, error) {
	out := api.PAMCaseHoldList{Items: []api.PAMCaseHold{}}
	c, err := s.read(ctx, who, caseID)
	if err != nil {
		return out, err
	}
	leads := c.has(who.Subject, roleLead) && c.works(who.Subject)
	if !s.manages(who, c) && !leads {
		return out, forbid("The lead of the case or an access administrator ends its holds.")
	}
	held, err := s.heldBy(ctx, who.Tenant, caseID)
	if err != nil {
		return out, err
	}
	if sessionID != "" {
		held = slices.DeleteFunc(held, func(v string) bool { return v != sessionID })
	}
	if len(held) == 0 {
		return out, refuseAs(http.StatusNotFound, "This case holds no such recording.")
	}
	if err := s.release(ctx, who, caseID, held); err != nil {
		return out, err
	}
	return s.Holds(ctx, who, caseID)
}

// Holds says what the case asked to keep and what is true of each recording now.
func (s *Service) Holds(ctx context.Context, who Caller, caseID string) (api.PAMCaseHoldList, error) {
	out := api.PAMCaseHoldList{Items: []api.PAMCaseHold{}}
	err := s.Store.WithTenant(ctx, who.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT h.session_id::text, h.state, h.set_by, h.set_at, coalesce(r.legal_hold, false),
				coalesce(r.status, ''), coalesce(r.legal_hold_reason, '')
			FROM pam_case_holds h LEFT JOIN pam_session_recordings r ON r.tenant_id = h.tenant_id AND r.session_id = h.session_id
			WHERE h.tenant_id = $1 AND h.case_id = $2 ORDER BY h.set_at, h.session_id`, who.Tenant, caseID)
		if err != nil {
			return err
		}
		out.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (h api.PAMCaseHold, err error) {
			var status, reason string
			if err := row.Scan(&h.SessionID, &h.State, &h.By, &h.At, &h.HeldNow, &status, &reason); err != nil {
				return h, err
			}
			h.At = h.At.UTC()
			h.Meaning = holdMeaning(h.State, h.HeldNow, status, reason)
			return h, nil
		})
		return err
	})
	return out, err
}

func holdMeaning(state string, heldNow bool, status, reason string) string {
	switch {
	case status == "deleted" || state == holdRemoved:
		return "The retention period removed this recording. Its index and signed digest stay."
	case state == holdNoRecording:
		return "This session has no recording to hold."
	case state == holdReleased && heldNow:
		return "This case released its hold. Another hold still keeps the recording."
	case state == holdReleased:
		return "This case released its hold. The retention period applies again."
	case state == holdHeld && !heldNow:
		return "Somebody released this hold outside the case. The retention period applies again."
	case state == holdByOther && !heldNow:
		return "The hold that kept this recording has ended. Hold it again to keep it."
	case state == holdByOther && strings.HasPrefix(reason, holdMarker):
		return "Held by another case."
	case state == holdByOther:
		return "Held by a person, outside any case. This case does not release it."
	}
	return "Held by this case."
}

// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// A case preserves a recording with its own row of the Core's free legal hold,
// beside whatever else keeps it.

const (
	holdHeld        = "held"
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
		default:
			if err := s.Recordings.HoldForCase(ctx, who.Tenant, id, who.Subject, caseID); err != nil {
				return out, err
			}
		}
		if err := s.setHold(ctx, who, caseID, commandID, id, state); err != nil {
			return out, err
		}
	}
	return s.Holds(ctx, who, caseID)
}

// release ends this case's own holds. A person's hold, another case's and an
// older one keep the recording.
func (s *Service) release(ctx context.Context, who Caller, caseID string, sessions []string) error {
	for _, id := range sessions {
		if !who.Session(id, RightRelease) {
			return forbid("You do not have the right to release the hold on session %s. Nothing was changed.", id)
		}
	}
	for _, id := range sessions {
		_, found, err := s.recording(ctx, who.Tenant, id)
		if err != nil {
			return err
		}
		if found {
			if s.Recordings == nil || !s.Recordings.Available() {
				return refuseAs(http.StatusServiceUnavailable, "Session recordings are not enabled on this installation.")
			}
			if err := s.Recordings.ReleaseForCase(ctx, who.Tenant, id, who.Subject, caseID); err != nil {
				return err
			}
		}
		if err := s.setHold(ctx, who, caseID, uuid.NewString(), id, holdReleased); err != nil {
			return err
		}
	}
	return nil
}

// mayEndHolds says why this person does not end the holds of the case now.
func (s *Service) mayEndHolds(who Caller, c *Case) error {
	leads := c.has(who.Subject, roleLead) && c.works(who.Subject)
	switch {
	case !s.manages(who, c) && !leads:
		return forbid("The lead of the case or an access administrator ends its holds.")
	case c.State == stateInReview:
		return conflict("This case is in review. Its reviewer decides whether the holds stay.")
	case c.State == stateClosed && c.ReviewHolds == "keep" && !s.manages(who, c):
		return forbid("The reviewer decided that these holds stay. Open the case again with a reason, or ask an access administrator.")
	}
	return nil
}

// Release ends the case's holds on request. approve holds each release to a
// second person, where the installation asks for two.
func (s *Service) Release(ctx context.Context, who Caller, caseID, sessionID string, approve func(sessionID string) error) (api.PAMCaseHoldList, error) {
	out := api.PAMCaseHoldList{Items: []api.PAMCaseHold{}}
	if err := authz.MayDecide(ctx, who.Tenant); err != nil {
		return out, err
	}
	c, err := s.read(ctx, who, caseID)
	if err != nil {
		return out, err
	}
	if err := s.mayEndHolds(who, c); err != nil {
		return out, err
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
	for _, id := range held {
		if err := approve(id); err != nil {
			return out, err
		}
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
				coalesce(r.status, ''),
				EXISTS (SELECT 1 FROM pam_recording_holds o WHERE o.tenant_id = $1 AND o.session_id = h.session_id AND o.case_id = $2::text),
				EXISTS (SELECT 1 FROM pam_recording_holds o WHERE o.tenant_id = $1 AND o.session_id = h.session_id AND o.case_id NOT IN ('', $2::text)),
				EXISTS (SELECT 1 FROM pam_recording_holds o WHERE o.tenant_id = $1 AND o.session_id = h.session_id AND o.case_id = '')
			FROM pam_case_holds h LEFT JOIN pam_session_recordings r ON r.tenant_id = h.tenant_id AND r.session_id = h.session_id
			WHERE h.tenant_id = $1 AND h.case_id = $2::uuid ORDER BY h.set_at, h.session_id`, who.Tenant, caseID)
		if err != nil {
			return err
		}
		out.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (h api.PAMCaseHold, err error) {
			var status string
			var k keeps
			if err := row.Scan(&h.SessionID, &h.State, &h.By, &h.At, &h.HeldNow, &status, &k.own, &k.otherCase, &k.person); err != nil {
				return h, err
			}
			h.At = h.At.UTC()
			h.Meaning = holdMeaning(h.State, h.HeldNow, status, k)
			return h, nil
		})
		return err
	})
	return out, err
}

// keeps says whose rows keep a recording now.
type keeps struct{ own, otherCase, person bool }

func holdMeaning(state string, heldNow bool, status string, k keeps) string {
	switch {
	case status == "deleted" || state == holdRemoved:
		return "The retention period removed this recording. Its index and signed digest stay."
	case state == holdNoRecording:
		return "This session has no recording to hold."
	case state == holdReleased && heldNow:
		return "This case released its hold. Another hold still keeps the recording."
	case state == holdReleased:
		return "This case released its hold. The retention period applies again."
	case !k.own && heldNow:
		return "Somebody released this case's hold outside the case. Another hold still keeps the recording."
	case !k.own:
		return "Somebody released this hold outside the case. The retention period applies again."
	case k.otherCase && k.person:
		return "Held by this case. Held by another case. Held by a person, outside any case."
	case k.otherCase:
		return "Held by this case. Held by another case."
	case k.person:
		return "Held by this case. Held by a person, outside any case."
	}
	return "Held by this case."
}

// HoldInReview implements api.PAMCaseHoldKeeper: during a review only the
// reviewer's decision ends what the case keeps.
func (s *Service) HoldInReview(ctx context.Context, tenantID, sessionID string) (reviewing bool, err error) {
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_case_holds h JOIN pam_cases c ON c.tenant_id = h.tenant_id AND c.case_id = h.case_id
			WHERE h.tenant_id = $1 AND h.session_id = $2 AND h.state = 'held' AND c.state = 'in_review')`, tenantID, sessionID).Scan(&reviewing)
	})
	return reviewing, err
}

// HoldsEndedElsewhere implements api.PAMCaseHoldKeeper: the lead of each case
// that kept the recording hears of it, without the case, the session or anybody
// named, since the message travels by mail.
func (s *Service) HoldsEndedElsewhere(ctx context.Context, tenantID, sessionID, by string) error {
	var cases []string
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT h.case_id::text FROM pam_case_holds h WHERE h.tenant_id = $1 AND h.session_id = $2 AND h.state = 'held'
			AND NOT EXISTS (SELECT 1 FROM pam_recording_holds r WHERE r.tenant_id = $1 AND r.session_id = $2 AND r.case_id = h.case_id::text)`,
			tenantID, sessionID)
		if err != nil {
			return err
		}
		cases, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return err
	}
	for _, id := range cases {
		var c *Case
		if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			c, err = loadCase(ctx, tx, tenantID, id, false)
			return err
		}); err != nil {
			return err
		}
		if err := s.tellLead(ctx, tenantID, c.ID+":"+sessionID, c.lead()); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) tellLead(ctx context.Context, tenantID, about, lead string) error {
	member, err := s.Store.GetTenantMember(ctx, tenantID, lead)
	if store.IsNotFound(err) || s.Outbox == nil {
		return nil
	}
	if err != nil || member.Status != "active" || member.Email == "" {
		return err
	}
	ref := privacy.SubjectRef(tenantID, lead)
	key := "pam-case:hold-ended:" + uuid.NewSHA1(idSpace, []byte(tenantID+"\x00"+about)).String() + ":" + s.now().Format(time.RFC3339)
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindCaseHoldEnded, TenantID: tenantID, OperationID: key, Subject: "A legal hold was ended",
		Detail:   "A legal hold that one of your access cases relies on was ended outside the case. Open Access cases and look at the preserved recordings.",
		Severity: notify.AlertSeverityWarning, Recipient: &notify.AlertRecipient{Kind: "reviewer", Subject: ref, DisplayName: member.DisplayName, Email: member.Email}})
	if err != nil {
		return err
	}
	return s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.Outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: notify.DestinationPAMCase,
			IdempotencyKey: key, EffectLane: notify.DestinationPAMCase + ":" + ref, Payload: payload})
		return err
	})
}

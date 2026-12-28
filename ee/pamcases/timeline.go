// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/pamsearch"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// Bounds of one look at a timeline.
const (
	maxSessionBytes = 16 << 20
	maxSessionLines = 1000
	maxTimeline     = 5000
	// What one list of a case takes; one more row is read, so that a list that is
	// longer is named as a gap.
	maxLines     = 2000
	maxNotes     = 1000
	maxEvidence  = 100
	maxCheckouts = 500
	maxRuleLines = 100
	maxChanges   = 500
	pageBytes    = 8 << 20
)

// The sources a timeline line names.
const (
	sourceCase       = "case record"
	sourcePerson     = "added by a person"
	sourceSession    = "session record"
	sourceRecording  = "recording"
	sourceApproval   = "approval record"
	sourceCheckout   = "credential check-out"
	sourceRule       = "command rule"
	sourceEmergency  = "emergency access record"
	sourceFlag       = "account flag"
	sourceAudit      = "audit log"
	sourceEvidence   = "signed recording of another installation"
	withheldSentence = "You do not have the right to read this session now."
)

type gathered struct {
	items         []api.PAMCaseTimelineItem
	sessions      []api.PAMCaseSession
	read, refused []string
	leftOut       []string
	truncated     bool
}

func (g *gathered) add(at time.Time, source, sessionID, kind, what string, by string) {
	if len(g.items) >= maxTimeline {
		g.truncated = true
		return
	}
	g.items = append(g.items, api.PAMCaseTimelineItem{At: at.UTC(), Source: source, SessionID: sessionID, Kind: kind, Text: what, By: by})
}

type gatherOptions struct {
	// export asks for the right to take each session's content away.
	export bool
	// output also reads what the terminal showed.
	output bool
}

// session describes one linked session as far as the caller may see it now.
func (s *Service) session(ctx context.Context, who Caller, l link) (api.PAMCaseSession, *store.PAMSession, error) {
	out := api.PAMCaseSession{ID: l.sessionID, LinkedBy: l.linkedBy, LinkedAt: l.linkedAt.UTC()}
	if !who.Session(l.sessionID, RightSee) {
		out.Withheld = withheldSentence
		return out, nil, nil
	}
	session, err := s.Store.GetPAMSession(ctx, who.Tenant, l.sessionID)
	if store.IsNotFound(err) {
		out.Withheld = "This installation no longer has this session."
		return out, nil, nil
	}
	if err != nil {
		return out, nil, err
	}
	out.TargetType, out.TargetID, out.Holder, out.RequestedBy = session.TargetType, session.TargetID, session.Subject, session.RequestedBy
	out.Status, out.StartedAt = session.Status, utc(&session.StartedAt)
	rec, found, err := s.recording(ctx, who.Tenant, l.sessionID)
	if err != nil {
		return out, nil, err
	}
	switch {
	case !found:
		out.Recording = "none"
	case rec.Status == "deleted":
		out.Recording = "removed by retention"
	default:
		out.Recording, out.Held = rec.Status, rec.LegalHold
		if who.Can(authz.AgentsRead) {
			out.GatewayID = rec.GatewayAgentID
		}
	}
	return out, &session, nil
}

// gather builds the timeline from what the product knows about the sessions of
// a case, asking for the right to each session now.
func (s *Service) gather(ctx context.Context, who Caller, c *Case, o gatherOptions) (*gathered, error) {
	g := &gathered{items: []api.PAMCaseTimelineItem{}, sessions: []api.PAMCaseSession{}}
	var targets []string
	var from, until time.Time
	for _, l := range c.active() {
		view, session, err := s.session(ctx, who, l)
		if err != nil {
			return nil, err
		}
		g.sessions = append(g.sessions, view)
		right := RightRead
		if o.export {
			right = RightExport
		}
		content := who.Session(l.sessionID, right)
		if session == nil && !content {
			g.refused = append(g.refused, l.sessionID)
			g.leftOut = append(g.leftOut, "Session "+l.sessionID+": "+view.Withheld)
			continue
		}
		g.read = append(g.read, l.sessionID)
		g.add(l.linkedAt, sourceCase, l.sessionID, "linked", "Session added to the case", l.linkedBy)
		if session != nil {
			if err := s.sessionLines(ctx, who, g, *session); err != nil {
				return nil, err
			}
			targets = append(targets, session.TargetID)
			end := session.ExpiresAt
			if session.EndedAt != nil {
				end = *session.EndedAt
			}
			if from.IsZero() || session.StartedAt.Before(from) {
				from = session.StartedAt
			}
			if end.After(until) {
				until = end
			}
		} else {
			g.leftOut = append(g.leftOut, "Session "+l.sessionID+": the session record, which you may not read now.")
		}
		if content {
			if err := s.recordingLines(ctx, who, g, l.sessionID, o.output); err != nil {
				return nil, err
			}
		} else {
			g.leftOut = append(g.leftOut, "Session "+l.sessionID+": what its recording shows, which you may not read now.")
		}
	}
	if err := s.changes(ctx, who, g, targets, from, until); err != nil {
		return nil, err
	}
	return g, s.caseLines(ctx, who, c, g)
}

func (s *Service) sessionLines(ctx context.Context, who Caller, g *gathered, p store.PAMSession) error {
	on := p.TargetType + " " + p.TargetID
	g.add(p.StartedAt, sourceSession, p.ID, "started", fmt.Sprintf("Session on %s started for %s with role %s. Reason: %s", on, p.Subject, p.Role, p.Reason), p.RequestedBy)
	if p.RevocationRequestedAt != nil {
		g.add(*p.RevocationRequestedAt, sourceSession, p.ID, "stopped", "Somebody asked to end the session: "+p.RevocationReason, p.RevocationRequestedBy)
	}
	if p.EndedAt != nil {
		g.add(*p.EndedAt, sourceSession, p.ID, "ended", "Session ended with status "+p.Status, "")
	}
	if p.ApprovalRequestID != "" {
		if who.Can(authz.ApprovalPrivilegedAccess.Right()) {
			if err := s.approvalLines(ctx, who.Tenant, g, p); err != nil {
				return err
			}
		} else {
			g.leftOut = append(g.leftOut, "Session "+p.ID+": its approvals, which only approvers of privileged access read.")
		}
	}
	for _, part := range []struct {
		path, name string
		add        func(context.Context, Caller, *gathered, store.PAMSession) error
	}{
		{"/api/v1/access/sessions/" + p.ID + "/actions", "command rule decisions", s.ruleLines},
		{"/api/v1/access/checkouts", "password check-outs", s.checkoutLines},
		{"/api/v1/access/emergency-sessions", "emergency access", s.emergencyLines},
		{"/api/v1/access/account-flags", "account flags", s.flagLines},
	} {
		if !who.Route(part.path, authz.AccessRead) {
			g.leftOut = append(g.leftOut, "Session "+p.ID+": "+part.name+", which you may not read now.")
			continue
		}
		if err := part.add(ctx, who, g, p); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ruleLines(ctx context.Context, who Caller, g *gathered, p store.PAMSession) error {
	actions, err := s.Store.ListPAMCommandActions(ctx, who.Tenant, p.ID, maxRuleLines+1, nil, "")
	if err != nil {
		return err
	}
	if len(actions) > maxRuleLines {
		actions = actions[:maxRuleLines]
		g.leftOut = append(g.leftOut, fmt.Sprintf("Session %s: command rule decisions older than the newest %d, the limit of this list.", p.ID, maxRuleLines))
	}
	for _, a := range actions {
		g.add(a.ObservedAt, sourceRule, p.ID, "alert", "A command rule stopped or held a command ("+a.Status+"): "+a.Reason, "")
	}
	return nil
}

func (s *Service) checkoutLines(ctx context.Context, who Caller, g *gathered, p store.PAMSession) error {
	checkouts, err := s.Store.ListPAMCheckoutsOfTarget(ctx, who.Tenant, p.TargetType, p.TargetID, p.StartedAt, endOf(p), maxCheckouts+1)
	if err != nil {
		return err
	}
	if len(checkouts) > maxCheckouts {
		checkouts = checkouts[:maxCheckouts]
		g.leftOut = append(g.leftOut, fmt.Sprintf("Session %s: password check-outs after the first %d during it, the limit of this list.", p.ID, maxCheckouts))
	}
	for _, out := range checkouts {
		g.add(out.RevealedAt, sourceCheckout, p.ID, "credential", "A password of "+p.TargetType+" "+p.TargetID+" was checked out: "+out.Reason, out.RequestedBy)
	}
	return nil
}

func (s *Service) emergencyLines(ctx context.Context, who Caller, g *gathered, p store.PAMSession) error {
	grant, err := s.Store.GetPAMEmergencyGrant(ctx, who.Tenant, p.ID)
	if errors.Is(err, store.ErrPAMEmergencyGrantNotFound) {
		return nil
	}
	if err == nil {
		g.add(grant.OpenedAt, sourceEmergency, p.ID, "alert", "Emergency access without approval: "+grant.Reason, grant.Responder)
	}
	return err
}

func (s *Service) flagLines(ctx context.Context, who Caller, g *gathered, p store.PAMSession) error {
	flag, err := s.Store.GetPAMAccountFlag(ctx, who.Tenant, p.TargetType, p.TargetID)
	if errors.Is(err, store.ErrPAMAccountFlagNotFound) {
		return nil
	}
	if err == nil {
		g.add(flag.FlaggedAt, sourceFlag, p.ID, "alert", "The account of "+p.TargetType+" "+p.TargetID+" is flagged ("+flag.Status+"): "+strings.Join(flag.Reasons, ", "), "")
	}
	return err
}

func endOf(p store.PAMSession) time.Time {
	if p.EndedAt != nil {
		return *p.EndedAt
	}
	return p.ExpiresAt
}

func (s *Service) approvalLines(ctx context.Context, tenantID string, g *gathered, p store.PAMSession) error {
	request, err := s.Store.GetOperationApproval(ctx, tenantID, p.ApprovalRequestID)
	if store.IsNotFound(err) || errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	g.add(request.CreatedAt, sourceApproval, p.ID, "requested", "Approval asked: "+request.Reason, request.Requester)
	return s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT approver, decision, reason, decided_at, sole_operator FROM operation_approval_decisions
			WHERE tenant_id = $1 AND request_id = $2 ORDER BY decided_at, approver LIMIT 50`, tenantID, p.ApprovalRequestID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var approver, decision, reason string
			var at time.Time
			var alone bool
			if err := rows.Scan(&approver, &decision, &reason, &at, &alone); err != nil {
				return err
			}
			what := "Approval decided: " + decision
			if alone {
				what += " (their own request, single-operator mode)"
			}
			if reason != "" {
				what += ". " + reason
			}
			g.add(at, sourceApproval, p.ID, "decided", what, approver)
		}
		return rows.Err()
	})
}

// recordingLines reads what a recording shows. The read is recorded first, as
// playback does.
func (s *Service) recordingLines(ctx context.Context, who Caller, g *gathered, sessionID string, output bool) error {
	rec, found, err := s.recording(ctx, who.Tenant, sessionID)
	if err != nil || !found {
		return err
	}
	if rec.Status == "deleted" {
		if rec.DeletedAt != nil {
			g.add(*rec.DeletedAt, sourceRecording, sessionID, "removed", "The retention period removed the recording. Its commands can no longer be read.", "")
		}
		return nil
	}
	if s.Recordings == nil || !s.Recordings.Available() {
		g.leftOut = append(g.leftOut, "Session "+sessionID+": session recordings are not enabled on this installation.")
		return nil
	}
	if err := s.Recordings.RecordRead(ctx, who.Tenant, sessionID, who.Subject); err != nil {
		return err
	}
	lines, count := pamsearch.Lines{}, 0
	emit := func(line pamsearch.Line) bool {
		if !output && (line.Source == "output" || line.Source == "result") {
			return true
		}
		if count >= maxSessionLines {
			return false
		}
		count++
		g.add(rec.StartedAt.Add(time.Duration(line.AtMillis)*time.Millisecond), sourceRecording, sessionID, line.Source, lineText(line), "")
		return true
	}
	complete := true
	for from, total := 0, 0; ; {
		frames, next, err := s.Recordings.Frames(ctx, who.Tenant, sessionID, from, 50, pageBytes)
		if err != nil {
			return err
		}
		for _, f := range frames {
			total += len(f)
		}
		if !lines.Read(frames, emit) {
			complete = false
			break
		}
		if next == from {
			break
		}
		from = next
		if total > maxSessionBytes {
			complete = false
			break
		}
	}
	if complete {
		complete = lines.Flush(emit)
	}
	if !complete {
		g.truncated = true
		g.leftOut = append(g.leftOut, "Session "+sessionID+": the rest of its recording. Open the recording to read all of it.")
	}
	return nil
}

// lineText names what a bare value of a request is, such as an exit status.
func lineText(l pamsearch.Line) string {
	if l.Source == "request" && l.Kind != "" {
		return l.Kind + ": " + l.Text
	}
	return l.Text
}

var changePrefixes = []string{"pam.target", "pam.account", "pam.folder", "pam.template", "pam.auto_approval_rule", "pam.emergency.responder", "access."}

// changes adds what was changed about the targets around the sessions, from the
// audit log, for a reader of it.
func (s *Service) changes(ctx context.Context, who Caller, g *gathered, targets []string, from, until time.Time) error {
	if len(targets) == 0 || s.Audit == nil {
		return nil
	}
	if !who.Route("/api/v1/audit/events", authz.AuditRead) {
		g.leftOut = append(g.leftOut, "Changes to the targets, which only readers of the audit log see.")
		return nil
	}
	records, err := s.Audit.Search(ctx, audit.Query{TenantID: who.Tenant, Since: from.Add(-24 * time.Hour), Until: until.Add(24 * time.Hour),
		ContainsAny: targets})
	if err != nil {
		return err
	}
	// The kind is looked at before the limit, so that no other record pushes a
	// change out of the list.
	records = slices.DeleteFunc(records, func(r audit.Record) bool {
		return !slices.ContainsFunc(changePrefixes, func(p string) bool { return strings.HasPrefix(r.Type, p) })
	})
	if len(records) > maxChanges {
		records = records[len(records)-maxChanges:]
		g.leftOut = append(g.leftOut, fmt.Sprintf("Changes to the targets older than the newest %d, the limit of this list.", maxChanges))
	}
	for _, r := range records {
		by := ""
		if r.Actor != nil {
			by = r.Actor.Subject
		}
		g.add(r.Time, sourceAudit, "", "change", "Recorded change "+r.Type, by)
	}
	return nil
}

// caseLines adds what the case itself holds: lines that people wrote, the
// recordings brought from elsewhere and the decisions on the case.
func (s *Service) caseLines(ctx context.Context, who Caller, c *Case, g *gathered) error {
	g.add(c.OpenedAt, sourceCase, "", "opened", "Case opened", c.OpenedBy)
	if c.ClosedAt != nil {
		g.add(*c.ClosedAt, sourceCase, "", "closed", "Case closed after review", c.ReviewedBy)
	}
	err := s.Store.WithTenant(ctx, who.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT happened_at, body, author FROM pam_case_lines WHERE tenant_id = $1 AND case_id = $2
			ORDER BY happened_at, line_id LIMIT $3`, who.Tenant, c.ID, maxLines+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for count := 0; rows.Next(); count++ {
			var at time.Time
			var body, author string
			if err := rows.Scan(&at, &body, &author); err != nil {
				return err
			}
			if count == maxLines {
				g.leftOut = append(g.leftOut, fmt.Sprintf("Lines that people wrote after the first %d, the limit of this list.", maxLines))
				continue
			}
			g.add(at, sourcePerson, "", "line", body, author)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	evidence, err := s.evidence(ctx, who.Tenant, c.ID)
	if err != nil {
		return err
	}
	if len(evidence) > maxEvidence {
		evidence = evidence[:maxEvidence]
		g.leftOut = append(g.leftOut, fmt.Sprintf("Recordings of other installations after the first %d, the limit of this list.", maxEvidence))
	}
	for _, e := range evidence {
		g.add(e.StartedAt, sourceEvidence, e.SessionID, "started", "Recording of a session on "+e.Installation+" begins", "")
		// What the other installation's session showed takes the same right as here.
		if !who.Can(authz.RecordingsRead) {
			g.leftOut = append(g.leftOut, "The commands of the recording from "+e.Installation+", which you may not read now.")
			continue
		}
		for _, line := range e.lines {
			g.add(e.StartedAt.Add(time.Duration(line.AtMillis)*time.Millisecond), sourceEvidence, e.SessionID, line.Source, line.Text, "")
		}
		if e.truncated {
			g.truncated = true
			g.leftOut = append(g.leftOut, "The rest of the recording from "+e.Installation+".")
		}
	}
	sort.SliceStable(g.items, func(i, j int) bool { return g.items[i].At.Before(g.items[j].At) })
	return nil
}

type evidenceRow struct {
	api.PAMCaseEvidence
	lines     []EvidenceLine
	truncated bool
}

func (s *Service) evidence(ctx context.Context, tenantID, caseID string) (out []evidenceRow, err error) {
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT evidence_id::text, installation_id::text, installation, session_id, manifest_sha256,
			started_at, sealed_at, bytes, chunks, lines, lines_truncated, added_by, added_at
			FROM pam_case_evidence WHERE tenant_id = $1 AND case_id = $2 ORDER BY started_at, evidence_id LIMIT $3`, tenantID, caseID, maxEvidence+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (e evidenceRow, err error) {
			var lines string
			if err := r.Scan(&e.ID, &e.InstallationID, &e.Installation, &e.SessionID, &e.ManifestSHA256, &e.StartedAt, &e.SealedAt,
				&e.Bytes, &e.Chunks, &lines, &e.truncated, &e.AddedBy, &e.AddedAt); err != nil {
				return e, err
			}
			e.StartedAt, e.SealedAt, e.AddedAt = e.StartedAt.UTC(), e.SealedAt.UTC(), e.AddedAt.UTC()
			// An erasure may have cleared the text; then there are no lines left to read.
			if json.Unmarshal([]byte(lines), &e.lines) != nil {
				e.lines = nil
			}
			return e, nil
		})
		return err
	})
	return out, err
}

// Timeline answers one look at the timeline, and records it.
func (s *Service) Timeline(ctx context.Context, who Caller, caseID string, output bool) (api.PAMCaseTimeline, error) {
	c, err := s.readAsMember(ctx, who, caseID)
	if err != nil {
		return api.PAMCaseTimeline{}, err
	}
	g, err := s.gather(ctx, who, c, gatherOptions{output: output})
	if err != nil {
		return api.PAMCaseTimeline{}, err
	}
	if err := s.look(ctx, who, caseID, "timeline", g.read, g.refused); err != nil {
		return api.PAMCaseTimeline{}, err
	}
	return api.PAMCaseTimeline{Items: g.items, Sessions: g.sessions, LeftOut: nonNil(g.leftOut), Truncated: g.truncated}, nil
}

// Get returns a case and its people, sessions, holds and latest looks. It
// shows of each session only what the caller may see now.
func (s *Service) Get(ctx context.Context, who Caller, caseID string) (api.PAMCase, error) {
	c, err := s.read(ctx, who, caseID)
	if err != nil {
		return api.PAMCase{}, err
	}
	member := c.member(who.Subject)
	out := api.PAMCase{ID: c.ID, Title: c.Title, State: c.State, Revision: c.Revision, Lead: c.lead(), OpenedBy: c.OpenedBy,
		OpenedAt: c.OpenedAt.UTC(), ClosedAt: utc(c.ClosedAt), Member: member, People: []api.PAMCasePerson{},
		Sessions: []api.PAMCaseSession{}, Holds: []api.PAMCaseHold{}, Evidence: []api.PAMCaseEvidence{}, Looks: []api.PAMCaseLook{}}
	for _, p := range c.people {
		if !p.removed {
			out.People = append(out.People, api.PAMCasePerson{Subject: p.Subject, Role: p.Role, AddedBy: p.AddedBy, AddedAt: p.AddedAt.UTC()})
		}
	}
	leads := c.has(who.Subject, roleLead) && c.works(who.Subject)
	out.MayChange = c.works(who.Subject) && c.State != stateClosed
	out.MayManageTeam = leads || s.manages(who, c)
	out.MayReleaseHolds = s.mayEndHolds(who, c) == nil
	if !s.Regulated && c.works(who.Subject) {
		if out.MayReviewAlone, err = s.Store.SingleOperatorStanding(ctx, who.Tenant, who.Subject, authz.ApprovalPrivilegedAccess); err != nil {
			return out, err
		}
	}
	for i := range out.People {
		if out.People[i].Role != roleReviewer {
			continue
		}
		session, known, err := who.Other(out.People[i].Subject)
		if err != nil {
			return out, err
		}
		if !known {
			continue
		}
		blocking, unseen, err := s.unreadable(ctx, who.Tenant, c, session)
		if err != nil {
			return out, err
		}
		out.People[i].CannotRead = append(blocking, unseen...)
		// Which sessions are in the case is for its people alone.
		if !member && len(out.People[i].CannotRead) > 0 {
			out.People[i].CannotRead = []string{"some of the sessions of this case"}
		}
	}
	// An administrator outside the team looks after the team and reads nothing of the case.
	if !member {
		return out, nil
	}
	out.Reason, out.Finding, out.Done, out.OpenItems = c.Reason, c.Finding, c.Done, c.OpenItems
	out.ReviewComment, out.ReopenReason, out.ReviewedBy, out.ReviewedAlone = c.ReviewComment, c.ReopenReason, c.ReviewedBy, c.ReviewedAlone
	read, refused := []string{}, []string{}
	for _, l := range c.active() {
		view, session, err := s.session(ctx, who, l)
		if err != nil {
			return out, err
		}
		if session == nil {
			refused = append(refused, l.sessionID)
		} else {
			read = append(read, l.sessionID)
		}
		out.Sessions = append(out.Sessions, view)
	}
	holds, err := s.Holds(ctx, who, caseID)
	if err != nil {
		return out, err
	}
	out.Holds = holds.Items
	evidence, err := s.evidence(ctx, who.Tenant, caseID)
	if err != nil {
		return out, err
	}
	for _, e := range evidence {
		out.Evidence = append(out.Evidence, e.PAMCaseEvidence)
	}
	if err := s.look(ctx, who, caseID, "case", read, refused); err != nil {
		return out, err
	}
	err = s.Store.WithTenant(ctx, who.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT who, what, read_sessions, refused_sessions, at FROM pam_case_looks
			WHERE tenant_id = $1 AND case_id = $2 ORDER BY at DESC, look_id LIMIT 50`, who.Tenant, caseID)
		if err != nil {
			return err
		}
		out.Looks, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (l api.PAMCaseLook, err error) {
			err = r.Scan(&l.By, &l.What, &l.Read, &l.Refused, &l.At)
			l.At = l.At.UTC()
			return l, err
		})
		return err
	})
	return out, err
}

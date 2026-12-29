// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Service does the work of the feature.
type Service struct {
	Store *store.Store
	Log   *events.Log
	// Outbox carries the notices to the lead of a case.
	Outbox     *orchestrator.Outbox
	Signer     api.PQCCampaignClosureSigner
	Recordings editionseam.PAMCaseRecordings
	Audit      *audit.Service
	// Regulated refuses every act by one person alone.
	Regulated bool
	// Mode answers the license at the moment of each act.
	Mode func() license.Mode
	Now  func() time.Time
}

// Caller is the person who acts, with their rights of this moment.
type Caller struct {
	Tenant, Subject string
	// Can asks for a permission in the organization.
	Can func(authz.Permission) bool
	// Session asks for one right to one session, as the route of that session would.
	Session func(sessionID string, right Right) bool
	// Other asks the same for another person; known is false when trstctl cannot
	// tell what they hold before they sign in.
	Other func(subject string) (session func(sessionID string, right Right) bool, known bool, err error)
	// Route asks whether the caller may read one of Core's own lists now, as
	// that list's address would.
	Route func(path string, perm authz.Permission) bool
}

// Right is what somebody does with one session.
type Right string

// The rights to one session, each the one its own Core route asks for.
const (
	RightSee     Right = "see"
	RightRead    Right = "read"
	RightExport  Right = "export"
	RightHold    Right = "hold"
	RightRelease Right = "release"
)

const (
	maxSessions = 100
	maxPeople   = 100
	maxCases    = 200
)

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// writable refuses anything new once the license lapsed.
func (s *Service) writable() error {
	if s.Mode != nil && s.Mode() != license.ModeEnabled {
		return forbid("The Enterprise license is not in force now. You can read, finish and export the cases that exist; renew the license to start something new.")
	}
	return nil
}

// text checks one field that a person wrote.
func text(value, name string, most int, needed bool) (string, error) {
	value = strings.TrimSpace(value)
	if needed && value == "" {
		return "", refuse("Write %s.", name)
	}
	if utf8.RuneCountInString(value) > most || !utf8.ValidString(value) {
		return "", refuse("Keep %s to %d characters.", name, most)
	}
	return value, nil
}

func names(values []string) ([]string, error) {
	out := []string{}
	for _, v := range values {
		v, err := text(v, "a person's name", 320, false)
		if err != nil {
			return nil, err
		}
		if v != "" && !slices.ContainsFunc(out, func(o string) bool { return same(o, v) }) {
			out = append(out, v)
		}
	}
	if len(out) > maxPeople {
		return nil, refuse("A list takes at most %d people.", maxPeople)
	}
	return out, nil
}

// read returns a case that the caller takes part in or manages.
func (s *Service) read(ctx context.Context, who Caller, caseID string) (c *Case, err error) {
	err = s.Store.WithTenant(ctx, who.Tenant, func(tx pgx.Tx) error {
		c, err = loadCase(ctx, tx, who.Tenant, caseID, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	if !c.member(who.Subject) && !s.manages(who, c) {
		return nil, errNoCase
	}
	return c, nil
}

// manages reports whether the caller may look after the team of a case that
// does not look into them.
func (s *Service) manages(who Caller, c *Case) bool {
	return !c.about(who.Subject) && who.Can(authz.AccessWrite)
}

// readAsMember returns a case whose content the caller may read.
func (s *Service) readAsMember(ctx context.Context, who Caller, caseID string) (*Case, error) {
	c, err := s.read(ctx, who, caseID)
	if err != nil {
		return nil, err
	}
	if !c.member(who.Subject) {
		return nil, forbid("Only the people of this case read what is in it. Ask its lead to add you.")
	}
	return c, nil
}

// List returns the cases the caller takes part in or manages, newest first.
func (s *Service) List(ctx context.Context, who Caller) (api.PAMCaseList, error) {
	out := api.PAMCaseList{Items: []api.PAMCaseSummary{}}
	err := s.Store.WithTenant(ctx, who.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+caseColumns+` FROM pam_cases c WHERE tenant_id = $1
			AND ($2 OR EXISTS (SELECT 1 FROM pam_case_people p WHERE p.tenant_id = c.tenant_id AND p.case_id = c.case_id
				AND lower(p.subject) = lower($3) AND p.removed_at IS NULL AND p.role <> 'subject'))
			ORDER BY opened_at DESC, case_id LIMIT $4`, who.Tenant, who.Can(authz.AccessWrite), who.Subject, maxCases+1)
		if err != nil {
			return err
		}
		cases, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Case, error) { return scanCase(r) })
		if err != nil {
			return err
		}
		for _, c := range cases {
			if err := loadMembers(ctx, tx, who.Tenant, c); err != nil {
				return err
			}
			if !c.member(who.Subject) && !s.manages(who, c) {
				continue
			}
			if len(out.Items) == maxCases {
				out.Truncated = true
				break
			}
			out.Items = append(out.Items, api.PAMCaseSummary{ID: c.ID, Title: c.Title, State: c.State, Lead: c.lead(),
				OpenedAt: c.OpenedAt.UTC(), ClosedAt: utc(c.ClosedAt), Sessions: len(c.active()), Member: c.member(who.Subject)})
		}
		return nil
	})
	return out, err
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

// Open starts a case.
func (s *Service) Open(ctx context.Context, who Caller, caseID string, in api.PAMCaseOpenRequest) (err error) {
	if err := s.writable(); err != nil {
		return err
	}
	o := Opened{Head: Head{CaseID: caseID, CommandID: caseID, By: who.Subject}}
	if o.Title, err = text(in.Title, "a title", 200, true); err != nil {
		return err
	}
	if o.Reason, err = text(in.Reason, "why the case is opened", 4000, true); err != nil {
		return err
	}
	if o.Lead, err = text(in.Lead, "the lead", 320, false); err != nil {
		return err
	}
	if o.Lead == "" {
		o.Lead = who.Subject
	}
	if o.Investigators, err = names(in.Investigators); err != nil {
		return err
	}
	if o.Subjects, err = names(in.Subjects); err != nil {
		return err
	}
	for _, person := range append([]string{o.Lead, who.Subject}, o.Investigators...) {
		if slices.ContainsFunc(o.Subjects, func(v string) bool { return same(v, person) }) {
			return conflict("%s is a subject of this case and cannot open, lead or investigate it. Another person has to.", person)
		}
	}
	return s.Store.WithTenantEvent(ctx, who.Tenant, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := loadCase(ctx, tx, who.Tenant, caseID, true); !errors.Is(err, errNoCase) {
			return err // the same change sent again made the case already
		}
		return s.append(ctx, tx, who.Tenant, EventOpened, o)
	})
}

func finished(c *Case) error {
	switch c.State {
	case stateClosed:
		return conflict("This case is closed. Open it again, with a reason, to change it.")
	case stateInReview:
		return conflict("This case is in review and stays as it is until the reviewer decides.")
	}
	return nil
}

// SetPerson gives a person a role or takes it away.
func (s *Service) SetPerson(ctx context.Context, who Caller, caseID, commandID string, in api.PAMCasePersonRequest) error {
	person, err := text(in.Subject, "who the person is", 320, true)
	if err != nil {
		return err
	}
	if !slices.Contains([]string{roleLead, roleInvestigator, roleReviewer, roleSubject}, in.Role) {
		return refuse("The role is lead, investigator, reviewer or subject.")
	}
	// Taking a role away and naming a reviewer finish what was started.
	if !in.Remove && in.Role != roleReviewer {
		if err := s.writable(); err != nil {
			return err
		}
	}
	if _, err := s.read(ctx, who, caseID); err != nil {
		return err
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(_ pgx.Tx, c *Case) (string, any, error) {
		mayLead := c.has(who.Subject, roleLead) && c.works(who.Subject) && in.Role != roleLead
		if !s.manages(who, c) && !mayLead {
			return "", nil, forbid("The lead of the case or an access administrator changes its team.")
		}
		if c.State == stateClosed || (c.State == stateInReview && in.Role != roleReviewer) {
			return "", nil, finished(c)
		}
		// One person has one row, in the spelling that was recorded first.
		person := person
		if i := slices.IndexFunc(c.people, func(p Person) bool { return same(p.Subject, person) && p.Role == in.Role }); i >= 0 {
			person = c.people[i].Subject
		}
		if in.Role == roleReviewer && !in.Remove {
			if _, run := orchestrator.BundleRunPrincipal(person); run {
				return "", nil, conflict("The key of an access run reviews nothing. Name a person.")
			}
		}
		if in.Remove {
			if in.Role == roleLead {
				return "", nil, conflict("A case always has a lead. Name the new lead instead.")
			}
			if !c.has(person, in.Role) {
				return "", nil, refuseAs(http.StatusNotFound, "%s does not have that role.", person)
			}
			// Taking a subject off the list would open the case to the person it is about.
			if in.Role == roleSubject && !s.manages(who, c) {
				return "", nil, forbid("An access administrator takes a subject off a case.")
			}
		} else {
			if in.Role == roleSubject && (c.has(person, roleLead) || same(person, who.Subject)) {
				return "", nil, conflict("The lead of a case, and the person who changes it, cannot be named its subject. Change the lead first.")
			}
			if in.Role != roleSubject && c.about(person) {
				return "", nil, conflict("%s is a subject of this case, or held or asked for one of its sessions, and cannot take part in it.", person)
			}
			if len(c.people) >= maxPeople {
				return "", nil, refuse("A case takes at most %d people.", maxPeople)
			}
		}
		return EventPersonSet, PersonSet{Head: Head{caseID, commandID, who.Subject}, Person: person, Role: in.Role, Removed: in.Remove}, nil
	})
}

// working refuses whoever does not lead or investigate the case.
func working(c *Case, who Caller) error {
	if !c.works(who.Subject) {
		return forbid("Only the lead and the investigators of this case change it.")
	}
	return finished(c)
}

var errNoSession = refusal{sentence: "There is no such session, or you do not have the right to read it now.", status: http.StatusNotFound}

// Link puts a session of this installation into a case. It gives nobody access.
func (s *Service) Link(ctx context.Context, who Caller, caseID, commandID, sessionID string) error {
	if err := s.writable(); err != nil {
		return err
	}
	parsed, err := uuid.Parse(strings.TrimSpace(sessionID))
	if err != nil {
		return errNoSession
	}
	sessionID = parsed.String()
	if _, err := s.readAsMember(ctx, who, caseID); err != nil {
		return err
	}
	if !who.Session(sessionID, RightSee) && !who.Session(sessionID, RightRead) {
		return errNoSession
	}
	session, err := s.Store.GetPAMSession(ctx, who.Tenant, sessionID)
	if store.IsNotFound(err) {
		return errNoSession
	}
	if err != nil {
		return err
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(_ pgx.Tx, c *Case) (string, any, error) {
		if err := working(c, who); err != nil {
			return "", nil, err
		}
		for _, l := range c.active() {
			if l.sessionID == sessionID {
				return "", nil, nil
			}
		}
		if len(c.active()) >= maxSessions {
			return "", nil, refuse("A case takes at most %d sessions. Open a second case for the rest.", maxSessions)
		}
		for _, p := range c.people {
			if !p.removed && p.Role != roleSubject && (same(p.Subject, session.Subject) || same(p.Subject, session.RequestedBy)) {
				return "", nil, conflict("%s held or asked for this session, so cannot also look into it. Take %s off the team first.", p.Subject, p.Subject)
			}
		}
		return EventSessionLinked, SessionLinked{Head: Head{caseID, commandID, who.Subject}, SessionID: sessionID,
			Holder: session.Subject, Requester: session.RequestedBy}, nil
	})
}

// Unlink takes a session out of a case. A recording the case holds stays held.
func (s *Service) Unlink(ctx context.Context, who Caller, caseID, commandID, sessionID string) error {
	if _, err := s.readAsMember(ctx, who, caseID); err != nil {
		return err
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(tx pgx.Tx, c *Case) (string, any, error) {
		if err := working(c, who); err != nil {
			return "", nil, err
		}
		if !slices.ContainsFunc(c.active(), func(l link) bool { return l.sessionID == sessionID }) {
			return "", nil, refuseAs(http.StatusNotFound, "That session is not in this case.")
		}
		var held bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_case_holds WHERE tenant_id = $1 AND case_id = $2
			AND session_id = $3 AND state IN ('held', 'held_by_other'))`, who.Tenant, caseID, sessionID).Scan(&held); err != nil {
			return "", nil, err
		}
		if held {
			return "", nil, conflict("This case holds that recording. Release the hold first, then take the session out.")
		}
		return EventSessionUnlinked, SessionUnlinked{Head: Head{caseID, commandID, who.Subject}, SessionID: sessionID}, nil
	})
}

// AddLine adds a timeline line that the caller wrote.
func (s *Service) AddLine(ctx context.Context, who Caller, caseID, commandID string, in api.PAMCaseLineRequest) error {
	body, err := text(in.Text, "what happened", 2000, true)
	if err != nil {
		return err
	}
	at := in.HappenedAt.UTC()
	if at.IsZero() || at.After(s.now().Add(time.Hour)) || at.Year() < 2000 {
		return refuse("Give the time it happened, not in the future.")
	}
	if _, err := s.readAsMember(ctx, who, caseID); err != nil {
		return err
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(tx pgx.Tx, c *Case) (string, any, error) {
		if err := working(c, who); err != nil {
			return "", nil, err
		}
		if err := room(ctx, tx, "pam_case_lines", who.Tenant, caseID, maxLines, "lines"); err != nil {
			return "", nil, err
		}
		return EventLineAdded, LineAdded{Head: Head{caseID, commandID, who.Subject}, LineID: commandID, HappenedAt: at, Text: body}, nil
	})
}

// AddNote adds a note for the whole team or for the readers it names.
func (s *Service) AddNote(ctx context.Context, who Caller, caseID, commandID string, in api.PAMCaseNoteRequest) error {
	body, err := text(in.Body, "the note", 8000, true)
	if err != nil {
		return err
	}
	readers, err := names(in.Readers)
	if err != nil {
		return err
	}
	if _, err := s.readAsMember(ctx, who, caseID); err != nil {
		return err
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(tx pgx.Tx, c *Case) (string, any, error) {
		if c.State == stateClosed {
			return "", nil, finished(c)
		}
		if err := room(ctx, tx, "pam_case_notes", who.Tenant, caseID, maxNotes, "notes"); err != nil {
			return "", nil, err
		}
		for _, reader := range readers {
			if c.about(reader) {
				return "", nil, conflict("%s is a subject of this case and cannot read its notes.", reader)
			}
		}
		return EventNoteAdded, NoteAdded{Head: Head{caseID, commandID, who.Subject}, NoteID: commandID, Body: body, Readers: readers}, nil
	})
}

// room refuses a row that a list of the case could no longer show.
func room(ctx context.Context, tx pgx.Tx, table, tenantID, caseID string, most int, what string) error {
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1 AND case_id = $2`, tenantID, caseID).Scan(&count); err != nil {
		return err
	}
	if count >= most {
		return refuse("A case takes at most %d %s. Open a second case for the rest.", most, what)
	}
	return nil
}

// inCircle reports whether person is in the circle of a note of this case.
func inCircle(c *Case, n api.PAMCaseNote, person string) bool {
	if c.about(person) {
		return false
	}
	if same(n.Author, person) || slices.ContainsFunc(n.Readers, func(r string) bool { return same(r, person) }) {
		return true
	}
	return n.WholeTeam && c.member(person)
}

func (s *Service) allNotes(ctx context.Context, tenantID, caseID string) (out []api.PAMCaseNote, err error) {
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT n.note_id::text, n.body, n.author, n.whole_team, n.added_at,
			coalesce((SELECT array_agg(r.reader ORDER BY r.reader) FROM pam_case_note_readers r
				WHERE r.tenant_id = $1 AND r.case_id = $2 AND r.note_id = n.note_id), '{}')
			FROM pam_case_notes n WHERE n.tenant_id = $1 AND n.case_id = $2 ORDER BY n.added_at, n.note_id LIMIT $3`, tenantID, caseID, maxNotes+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (n api.PAMCaseNote, err error) {
			err = r.Scan(&n.ID, &n.Body, &n.Author, &n.WholeTeam, &n.AddedAt, &n.Readers)
			n.AddedAt = n.AddedAt.UTC()
			return n, err
		})
		return err
	})
	return out, err
}

// Notes returns the notes whose circle holds the caller, and how many do not.
func (s *Service) Notes(ctx context.Context, who Caller, caseID string) (api.PAMCaseNoteList, error) {
	out := api.PAMCaseNoteList{Items: []api.PAMCaseNote{}}
	c, err := s.readAsMember(ctx, who, caseID)
	if err != nil {
		return out, err
	}
	all, err := s.allNotes(ctx, who.Tenant, caseID)
	if err != nil {
		return out, err
	}
	if len(all) > maxNotes {
		all = all[:maxNotes]
	}
	for _, n := range all {
		if inCircle(c, n, who.Subject) {
			out.Items = append(out.Items, n)
		} else {
			out.Withheld++
		}
	}
	return out, s.look(ctx, who, caseID, "notes", nil, nil)
}

// look records that the caller read something of a case, before it is answered.
func (s *Service) look(ctx context.Context, who Caller, caseID, what string, read, refused []string) error {
	id := uuid.NewString()
	return s.Store.WithTenantEvent(ctx, who.Tenant, func(ctx context.Context, tx pgx.Tx) error {
		return s.append(ctx, tx, who.Tenant, EventLooked,
			Looked{Head: Head{caseID, id, who.Subject}, LookID: id, What: what, Read: nonNil(read), Refused: nonNil(refused)})
	})
}

// Submit sends the finding to review.
func (s *Service) Submit(ctx context.Context, who Caller, caseID, commandID string, in api.PAMCaseSubmitRequest) error {
	finding, err := text(in.Finding, "the finding", 8000, true)
	if err != nil {
		return err
	}
	done, err := text(in.Done, "what was done", 8000, true)
	if err != nil {
		return err
	}
	open, err := text(in.OpenItems, "what stays open", 8000, true)
	if err != nil {
		return refuse("Write what stays open, or that nothing does.")
	}
	if _, err := s.readAsMember(ctx, who, caseID); err != nil {
		return err
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(_ pgx.Tx, c *Case) (string, any, error) {
		if err := working(c, who); err != nil {
			return "", nil, err
		}
		if !c.has(who.Subject, roleLead) {
			return "", nil, forbid("The lead of the case sends it to review.")
		}
		if in.Revision != 0 && in.Revision != c.Revision {
			return "", nil, conflict("Somebody changed the case since you read it. Read it again, then send it to review.")
		}
		return EventSubmitted, Submitted{Head: Head{caseID, commandID, who.Subject}, Finding: finding, Done: done, OpenItems: open}, nil
	})
}

// independent reports whether subject added nothing to the case.
func (s *Service) independent(ctx context.Context, tx pgx.Tx, tenantID string, c *Case, subject string) (bool, error) {
	if c.workedOn(subject) || slices.ContainsFunc(c.links, func(l link) bool { return same(l.linkedBy, subject) }) {
		return false, nil
	}
	var wrote bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_case_lines WHERE tenant_id = $1 AND case_id = $2 AND lower(author) = lower($3))
		OR EXISTS (SELECT 1 FROM pam_case_evidence WHERE tenant_id = $1 AND case_id = $2 AND lower(added_by) = lower($3))`,
		tenantID, c.ID, subject).Scan(&wrote)
	return !wrote, err
}

// unreadable lists what of the linked sessions a person may not read, from what
// their rights say. Who may not read a recording there is, or, where there is
// none, nothing of the session, cannot decide about it (blocking). A record that
// somebody who decides may not see is unseen, and is named.
func (s *Service) unreadable(ctx context.Context, tenantID string, c *Case, may func(string, Right) bool) (blocking, unseen []string, err error) {
	for _, l := range c.active() {
		rec, found, err := s.recording(ctx, tenantID, l.sessionID)
		if err != nil {
			return nil, nil, err
		}
		recorded := found && rec.Status != "deleted"
		switch {
		case recorded && !may(l.sessionID, RightRead):
			blocking = append(blocking, "the recording of session "+l.sessionID)
		case !recorded && !may(l.sessionID, RightSee) && !may(l.sessionID, RightRead):
			blocking = append(blocking, "the record of session "+l.sessionID)
		case !may(l.sessionID, RightSee):
			unseen = append(unseen, "the record of session "+l.sessionID)
		}
	}
	return blocking, unseen, nil
}

// Review closes a case or returns it to its team.
func (s *Service) Review(ctx context.Context, who Caller, caseID, commandID string, in api.PAMCaseReviewRequest) error {
	if err := authz.MayDecide(ctx, who.Tenant); err != nil {
		return err
	}
	comment, err := text(in.Comment, "what you found in your review", 4000, !in.Accept)
	if err != nil {
		return err
	}
	if in.Holds != "" && in.Holds != "keep" && in.Holds != "release" {
		return refuse("holds is keep or release.")
	}
	seen, err := s.readAsMember(ctx, who, caseID)
	if err != nil {
		return err
	}
	alone := false
	if in.SingleOperator {
		if s.Regulated {
			return forbid("Single-operator review is not available under regulated governance. Another person reviews the case.")
		}
		standing, err := s.Store.SingleOperatorStanding(ctx, who.Tenant, who.Subject, authz.ApprovalPrivilegedAccess)
		if err != nil {
			return err
		}
		if !standing || !seen.works(who.Subject) {
			return forbid("Single-operator review is for the only operator of an organization who turned single-operator mode on. Somebody who did not investigate reviews this case.")
		}
		alone = true
	}
	held, err := s.heldBy(ctx, who.Tenant, caseID)
	if err != nil {
		return err
	}
	closing := in.Accept && seen.State == stateInReview
	if closing && len(held) > 0 && in.Holds == "" {
		return conflict("This case holds %d recording(s). Say whether the holds stay (keep) or end (release).", len(held))
	}
	decide := func(tx pgx.Tx, c *Case) error {
		if c.State != stateInReview {
			return conflict("This case is not waiting for a review.")
		}
		if !alone {
			ok, err := s.independent(ctx, tx, who.Tenant, c, who.Subject)
			if err != nil {
				return err
			}
			if !c.has(who.Subject, roleReviewer) || !ok {
				return forbid("A reviewer of this case who did not investigate it decides. Ask the lead to name one.")
			}
		}
		if in.Revision != 0 && in.Revision != c.Revision {
			return conflict("Somebody changed the case since you read it. Read it again, then decide.")
		}
		return nil
	}
	// The right to review is settled before any hold ends.
	if err := s.Store.WithTenant(ctx, who.Tenant, func(tx pgx.Tx) error {
		var done bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_case_commands WHERE tenant_id = $1 AND case_id = $2 AND command_id = $3)`,
			who.Tenant, caseID, commandID).Scan(&done); err != nil || done {
			return err
		}
		c, err := loadCase(ctx, tx, who.Tenant, caseID, false)
		if err != nil {
			return err
		}
		return decide(tx, c)
	}); err != nil {
		return err
	}
	var unseen []string
	if in.Accept {
		unread, notSeen, err := s.unreadable(ctx, who.Tenant, seen, who.Session)
		unseen = notSeen
		if err != nil {
			return err
		}
		if len(unread) > 0 {
			return forbid("You cannot close this case, because you cannot read what it is about now: %s. Get the right to read it, or somebody else reviews.",
				strings.Join(unread, "; "))
		}
	}
	if closing && in.Holds == "release" {
		if err := s.release(ctx, who, caseID, held); err != nil {
			return err
		}
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(tx pgx.Tx, c *Case) (string, any, error) {
		if err := decide(tx, c); err != nil {
			return "", nil, err
		}
		return EventReviewed, Reviewed{Head: Head{caseID, commandID, who.Subject}, Accepted: in.Accept, Comment: comment,
			Alone: alone, Holds: in.Holds, Unseen: unseen}, nil
	})
}

// Reopen opens a closed case again, with a reason.
func (s *Service) Reopen(ctx context.Context, who Caller, caseID, commandID, reason string) error {
	if err := s.writable(); err != nil {
		return err
	}
	reason, err := text(reason, "why the case is opened again", 4000, true)
	if err != nil {
		return err
	}
	if _, err := s.read(ctx, who, caseID); err != nil {
		return err
	}
	return s.change(ctx, who.Tenant, caseID, commandID, func(_ pgx.Tx, c *Case) (string, any, error) {
		leads := c.has(who.Subject, roleLead) && c.works(who.Subject)
		if !s.manages(who, c) && !leads {
			return "", nil, forbid("The lead of the case or an access administrator opens it again.")
		}
		if c.State != stateClosed {
			return "", nil, conflict("This case is not closed.")
		}
		return EventReopened, Reopened{Head: Head{caseID, commandID, who.Subject}, Reason: reason}, nil
	})
}

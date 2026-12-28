// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The events of the feature.
const (
	EventOpened          = "pam.case.opened"
	EventPersonSet       = "pam.case.person_set"
	EventSessionLinked   = "pam.case.session_linked"
	EventSessionUnlinked = "pam.case.session_unlinked"
	EventEvidenceAdded   = "pam.case.evidence_added"
	EventLineAdded       = "pam.case.line_added"
	EventNoteAdded       = "pam.case.note_added"
	EventHoldSet         = "pam.case.hold_set"
	EventSubmitted       = "pam.case.submitted"
	EventReviewed        = "pam.case.reviewed"
	EventReopened        = "pam.case.reopened"
	EventLooked          = "pam.case.looked"
)

var eventTypes = []string{EventOpened, EventPersonSet, EventSessionLinked, EventSessionUnlinked, EventEvidenceAdded,
	EventLineAdded, EventNoteAdded, EventHoldSet, EventSubmitted, EventReviewed, EventReopened, EventLooked}

// Head is what every event of a case carries: the case, the change that made
// it and who did.
type Head struct {
	CaseID    string `json:"case_id"`
	CommandID string `json:"command_id"`
	By        string `json:"by"`
}

// Opened starts a case.
type Opened struct {
	Head
	Title         string   `json:"title"`
	Reason        string   `json:"reason"`
	Lead          string   `json:"lead"`
	Investigators []string `json:"investigators"`
	Subjects      []string `json:"subjects"`
}

// PersonSet gives a person a role in a case or takes it away. A new lead
// replaces the one before.
type PersonSet struct {
	Head
	Person  string `json:"person"`
	Role    string `json:"role"`
	Removed bool   `json:"removed"`
}

// SessionLinked puts a session into a case. Holder and requester are kept so
// that nobody investigates their own session.
type SessionLinked struct {
	Head
	SessionID string `json:"session_id"`
	Holder    string `json:"holder"`
	Requester string `json:"requester"`
}

// SessionUnlinked takes a session out of a case.
type SessionUnlinked struct {
	Head
	SessionID string `json:"session_id"`
}

// EvidenceAdded is a verified recording of another installation.
type EvidenceAdded struct {
	Head
	EvidenceID     string         `json:"evidence_id"`
	InstallationID string         `json:"installation_id"`
	Installation   string         `json:"installation"`
	SessionID      string         `json:"session_id"`
	ManifestSHA256 string         `json:"manifest_sha256"`
	GatewayID      string         `json:"gateway_id"`
	StartedAt      time.Time      `json:"started_at"`
	SealedAt       time.Time      `json:"sealed_at"`
	Bytes          int64          `json:"bytes"`
	Chunks         int            `json:"chunks"`
	Lines          []EvidenceLine `json:"lines"`
	Truncated      bool           `json:"truncated"`
}

// EvidenceLine is one command or statement of a brought recording, masked.
type EvidenceLine struct {
	AtMillis int64  `json:"at_millis"`
	Source   string `json:"source"`
	Text     string `json:"text"`
}

// LineAdded is a timeline line that a person wrote.
type LineAdded struct {
	Head
	LineID     string    `json:"line_id"`
	HappenedAt time.Time `json:"happened_at"`
	Text       string    `json:"text"`
}

// NoteAdded is a note. No readers means the whole team.
type NoteAdded struct {
	Head
	NoteID  string   `json:"note_id"`
	Body    string   `json:"body"`
	Readers []string `json:"readers"`
}

// HoldSet records what became of a recording's preservation for this case.
type HoldSet struct {
	Head
	SessionID string `json:"session_id"`
	State     string `json:"state"`
}

// Submitted sends the finding to review.
type Submitted struct {
	Head
	Finding   string `json:"finding"`
	Done      string `json:"done"`
	OpenItems string `json:"open_items"`
}

// Reviewed closes the case or returns it. Holds says what the reviewer decided
// about the recordings the case holds: keep or release.
type Reviewed struct {
	Head
	Accepted bool   `json:"accepted"`
	Comment  string `json:"comment"`
	Alone    bool   `json:"single_operator"`
	Holds    string `json:"holds"`
	// Unseen names what of the sessions the reviewer could not read.
	Unseen []string `json:"unseen"`
}

// Reopened opens a closed case again.
type Reopened struct {
	Head
	Reason string `json:"reason"`
}

// Looked records one look at a case: the sessions that were read and the ones
// that the reader had no right to at that moment.
type Looked struct {
	Head
	LookID  string   `json:"look_id"`
	What    string   `json:"what"`
	Read    []string `json:"read"`
	Refused []string `json:"refused"`
}

// projectedTables are all refilled by a rebuild.
var projectedTables = []string{"pam_cases", "pam_case_people", "pam_case_sessions", "pam_case_evidence", "pam_case_lines",
	"pam_case_notes", "pam_case_note_readers", "pam_case_holds", "pam_case_looks", "pam_case_commands"}

var _ projections.TransactionalTenantLifecycleProjection = (*Projection)(nil)

// Projection builds the read model from the events. Every step may be applied
// twice: the writer applies an event at once and the event tail applies it again.
type Projection struct{ store *store.Store }

// NewProjection returns the projection over st.
func NewProjection(st *store.Store) *Projection { return &Projection{store: st} }

// Name identifies the projection.
func (p *Projection) Name() string { return "pam_cases" }

// Reset clears the read model before a full replay.
func (p *Projection) Reset(ctx context.Context) error {
	tx, err := p.store.SystemPool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := p.ResetTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ResetTx clears the read model inside a rebuild.
func (p *Projection) ResetTx(ctx context.Context, tx pgx.Tx) error {
	for _, table := range projectedTables {
		//trstctl:system-query — cross-tenant by design: a full rebuild refills every tenant's rows.
		if _, err := tx.Exec(ctx, `DELETE FROM `+table); err != nil {
			return err
		}
	}
	return nil
}

// Apply projects one event in its own tenant transaction.
func (p *Projection) Apply(ctx context.Context, ev eventspec.Event) error {
	if !mine(ev.Type) && ev.Type != projections.EventTenantOffboarded {
		return nil
	}
	return p.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error { return p.ApplyTx(ctx, tx, ev) })
}

func mine(eventType string) bool {
	for _, t := range eventTypes {
		if t == eventType {
			return true
		}
	}
	return false
}

// ProjectsTenantLifecycle joins an organization's erasure to the Core's
// transaction.
func (p *Projection) ProjectsTenantLifecycle() {}

// ReplayTenantLifecycleTx erases the same rows when the history is read again.
func (p *Projection) ReplayTenantLifecycleTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	return p.ApplyTx(ctx, tx, ev)
}

// ApplyTx projects one event inside the given transaction.
func (p *Projection) ApplyTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	offboard := ev.Type == projections.EventTenantOffboarded
	if !offboard && !mine(ev.Type) {
		return nil
	}
	if err := p.store.SetTenantGUCTx(ctx, tx, ev.TenantID); err != nil {
		return err
	}
	if offboard {
		for _, table := range projectedTables {
			if _, err := tx.Exec(ctx, `DELETE FROM public.`+table+` WHERE tenant_id = $1`, ev.TenantID); err != nil {
				return err
			}
		}
		return nil
	}
	w := writer{ctx: ctx, tx: tx, tenant: ev.TenantID, at: ev.Time.UTC()}
	if err := json.Unmarshal(ev.Data, &w.head); err != nil {
		return fmt.Errorf("pamcases: decode %s: %w", ev.Type, err)
	}
	if ev.Type != EventOpened && ev.Type != EventLooked {
		// A change applied before, by the writer or by the tail, is applied once.
		var seen bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_case_commands WHERE tenant_id = $1 AND case_id = $2 AND command_id = $3)`,
			ev.TenantID, w.head.CaseID, w.head.CommandID).Scan(&seen); err != nil || seen {
			return err
		}
	}
	if err := w.apply(ev); err != nil {
		return err
	}
	if ev.Type == EventLooked {
		return nil
	}
	return w.exec(`INSERT INTO pam_case_commands (tenant_id, case_id, command_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		w.head.CaseID, w.head.CommandID)
}

type writer struct {
	ctx    context.Context
	tx     pgx.Tx
	tenant string
	at     time.Time
	head   Head
}

func (w writer) exec(query string, args ...any) error {
	_, err := w.tx.Exec(w.ctx, query, append([]any{w.tenant}, args...)...)
	return err
}

func (w writer) person(subject, role string) error {
	return w.exec(`INSERT INTO pam_case_people (tenant_id, case_id, subject, role, added_by, added_at) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id, case_id, subject, role) DO UPDATE SET removed_at = NULL, added_by = EXCLUDED.added_by, added_at = EXCLUDED.added_at`,
		w.head.CaseID, subject, role, w.head.By, w.at)
}

// bump counts a change of the case, so that a decision made on an older view is refused.
func (w writer) bump() error {
	return w.exec(`UPDATE pam_cases SET revision = revision + 1 WHERE tenant_id = $1 AND case_id = $2`, w.head.CaseID)
}

func decode[T any](ev eventspec.Event) (T, error) {
	var out T
	if err := json.Unmarshal(ev.Data, &out); err != nil {
		return out, fmt.Errorf("pamcases: decode %s: %w", ev.Type, err)
	}
	return out, nil
}

func (w writer) apply(ev eventspec.Event) error {
	id := w.head.CaseID
	switch ev.Type {
	case EventOpened:
		o, err := decode[Opened](ev)
		if err != nil {
			return err
		}
		tag, err := w.tx.Exec(w.ctx, `INSERT INTO pam_cases (tenant_id, case_id, title, reason, state, revision, opened_by, opened_at)
			VALUES ($1, $2, $3, $4, 'open', 1, $5, $6) ON CONFLICT DO NOTHING`, w.tenant, id, o.Title, o.Reason, o.By, w.at)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if err := w.person(o.Lead, roleLead); err != nil {
			return err
		}
		for _, who := range o.Investigators {
			if err := w.person(who, roleInvestigator); err != nil {
				return err
			}
		}
		for _, who := range o.Subjects {
			if err := w.person(who, roleSubject); err != nil {
				return err
			}
		}
		return nil
	case EventPersonSet:
		s, err := decode[PersonSet](ev)
		if err != nil {
			return err
		}
		if s.Removed {
			err = w.exec(`UPDATE pam_case_people SET removed_at = $5 WHERE tenant_id = $1 AND case_id = $2 AND subject = $3 AND role = $4`,
				id, s.Person, s.Role, w.at)
		} else {
			if s.Role == roleLead {
				if err := w.exec(`UPDATE pam_case_people SET removed_at = $3 WHERE tenant_id = $1 AND case_id = $2 AND role = 'lead' AND removed_at IS NULL`, id, w.at); err != nil {
					return err
				}
			}
			err = w.person(s.Person, s.Role)
		}
		if err != nil {
			return err
		}
		return w.bump()
	case EventSessionLinked:
		s, err := decode[SessionLinked](ev)
		if err != nil {
			return err
		}
		if err := w.exec(`INSERT INTO pam_case_sessions (tenant_id, case_id, session_id, holder, requester, linked_by, linked_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (tenant_id, case_id, session_id)
			DO UPDATE SET unlinked_at = NULL, linked_by = EXCLUDED.linked_by, linked_at = EXCLUDED.linked_at`,
			id, s.SessionID, s.Holder, s.Requester, s.By, w.at); err != nil {
			return err
		}
		return w.bump()
	case EventSessionUnlinked:
		s, err := decode[SessionUnlinked](ev)
		if err != nil {
			return err
		}
		if err := w.exec(`UPDATE pam_case_sessions SET unlinked_at = $4 WHERE tenant_id = $1 AND case_id = $2 AND session_id = $3`,
			id, s.SessionID, w.at); err != nil {
			return err
		}
		return w.bump()
	case EventEvidenceAdded:
		e, err := decode[EvidenceAdded](ev)
		if err != nil {
			return err
		}
		lines, err := json.Marshal(e.Lines)
		if err != nil {
			return err
		}
		if err := w.exec(`INSERT INTO pam_case_evidence (tenant_id, case_id, evidence_id, installation_id, installation, session_id,
			manifest_sha256, gateway_id, started_at, sealed_at, bytes, chunks, lines, lines_truncated, added_by, added_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) ON CONFLICT DO NOTHING`,
			id, e.EvidenceID, e.InstallationID, e.Installation, e.SessionID, e.ManifestSHA256, e.GatewayID, e.StartedAt, e.SealedAt,
			e.Bytes, e.Chunks, string(lines), e.Truncated, e.By, w.at); err != nil {
			return err
		}
		return w.bump()
	case EventLineAdded:
		l, err := decode[LineAdded](ev)
		if err != nil {
			return err
		}
		if err := w.exec(`INSERT INTO pam_case_lines (tenant_id, case_id, line_id, happened_at, body, author, added_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`, id, l.LineID, l.HappenedAt, l.Text, l.By, w.at); err != nil {
			return err
		}
		return w.bump()
	case EventNoteAdded:
		n, err := decode[NoteAdded](ev)
		if err != nil {
			return err
		}
		if err := w.exec(`INSERT INTO pam_case_notes (tenant_id, case_id, note_id, body, author, whole_team, added_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`, id, n.NoteID, n.Body, n.By, len(n.Readers) == 0, w.at); err != nil {
			return err
		}
		for _, reader := range n.Readers {
			if err := w.exec(`INSERT INTO pam_case_note_readers (tenant_id, case_id, note_id, reader) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
				id, n.NoteID, reader); err != nil {
				return err
			}
		}
		return w.bump()
	case EventHoldSet:
		h, err := decode[HoldSet](ev)
		if err != nil {
			return err
		}
		return w.exec(`INSERT INTO pam_case_holds (tenant_id, case_id, session_id, state, set_by, set_at) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (tenant_id, case_id, session_id) DO UPDATE SET state = EXCLUDED.state, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`,
			id, h.SessionID, h.State, h.By, w.at)
	case EventSubmitted:
		s, err := decode[Submitted](ev)
		if err != nil {
			return err
		}
		return w.exec(`UPDATE pam_cases SET state = 'in_review', revision = revision + 1, finding = $3, done_text = $4, open_items = $5,
			review_comment = '' WHERE tenant_id = $1 AND case_id = $2`, id, s.Finding, s.Done, s.OpenItems)
	case EventReviewed:
		r, err := decode[Reviewed](ev)
		if err != nil {
			return err
		}
		if !r.Accepted {
			return w.exec(`UPDATE pam_cases SET state = 'open', revision = revision + 1, review_comment = $3, reviewed_by = $4,
				reviewed_alone = $5 WHERE tenant_id = $1 AND case_id = $2`, id, r.Comment, r.By, r.Alone)
		}
		return w.exec(`UPDATE pam_cases SET state = 'closed', revision = revision + 1, review_comment = $3, reviewed_by = $4,
			reviewed_alone = $5, closed_at = $6, review_holds = $7, review_unseen = $8 WHERE tenant_id = $1 AND case_id = $2`, id, r.Comment, r.By, r.Alone, w.at, r.Holds, nonNil(r.Unseen))
	case EventReopened:
		r, err := decode[Reopened](ev)
		if err != nil {
			return err
		}
		return w.exec(`UPDATE pam_cases SET state = 'open', revision = revision + 1, reopen_reason = $3, closed_at = NULL
			WHERE tenant_id = $1 AND case_id = $2`, id, r.Reason)
	case EventLooked:
		l, err := decode[Looked](ev)
		if err != nil {
			return err
		}
		return w.exec(`INSERT INTO pam_case_looks (tenant_id, case_id, look_id, who, what, read_sessions, refused_sessions, at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`, id, l.LookID, l.By, l.What, nonNil(l.Read), nonNil(l.Refused), w.at)
	}
	return errors.New("pamcases: unknown event " + ev.Type)
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// append records one event and applies it in the caller's transaction.
func (s *Service) append(ctx context.Context, tx pgx.Tx, tenantID, eventType string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ev, err := s.Log.Append(ctx, events.Event{Type: eventType, TenantID: tenantID, Data: data})
	if err != nil {
		return err
	}
	return NewProjection(s.Store).ApplyTx(ctx, tx, ev)
}

// change makes one change of a case. The case row stays locked from the check to
// the event, so that two people who act at the same moment are served in turn
// and the second decides on what the first did. A change sent again is made once.
func (s *Service) change(ctx context.Context, tenantID, caseID, commandID string, fn func(pgx.Tx, *Case) (string, any, error)) error {
	return s.Store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		c, err := loadCase(ctx, tx, tenantID, caseID, true)
		if err != nil {
			return err
		}
		var done bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_case_commands WHERE tenant_id = $1 AND case_id = $2 AND command_id = $3)`,
			tenantID, caseID, commandID).Scan(&done); err != nil || done {
			return err
		}
		eventType, payload, err := fn(tx, c)
		if err != nil || eventType == "" {
			return err
		}
		return s.append(ctx, tx, tenantID, eventType, payload)
	})
}

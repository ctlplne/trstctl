// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
)

// Cases for privileged access are an Enterprise feature. Core keeps the routes,
// their contract and the refusal; the work is attached from outside and stays
// nil without a license. Opening, replaying, verifying, exporting and holding
// one recording are free and need neither a case nor a license.

// PAMCasesUnlicensed is what every way into the feature answers when no license
// attached it.
const PAMCasesUnlicensed = "Cases for privileged access need an Enterprise license. Without one, open, replay, verify, export and hold each recording."

// PAMCaseService answers the routes of the feature. op is the route's operation ID.
type PAMCaseService interface {
	ServePAMCases(a *API, op string, w http.ResponseWriter, r *http.Request)
}

// WithPAMCases attaches the licensed service.
func WithPAMCases(svc PAMCaseService) Option {
	return func(c *config) { c.pamCases = svc }
}

// PAMCaseHoldKeeper is what the recording routes ask the licensed cases before
// and after they release a recording.
type PAMCaseHoldKeeper interface {
	// HoldInReview reports whether a case that keeps the recording is in review.
	HoldInReview(ctx context.Context, tenantID, sessionID string) (bool, error)
	// HoldsEndedElsewhere tells the lead of each case that kept the recording.
	HoldsEndedElsewhere(ctx context.Context, tenantID, sessionID, by string) error
}

// DecideRecordingRelease holds the release of a recording to a second person,
// where the installation asks for two. The approval is for the holds that stand
// now: one that is placed later needs its own.
func (a *API) DecideRecordingRelease(ctx context.Context, tenantID string, r *http.Request, sessionID string) error {
	version := ""
	if a.store != nil {
		holds, err := a.store.ListPAMRecordingHolds(ctx, tenantID, sessionID)
		if err != nil {
			return err
		}
		var standing strings.Builder
		for _, h := range holds {
			fmt.Fprintf(&standing, "%q %q %s\n", h.CaseID, h.Subject, h.PlacedAt.UTC().Format(time.RFC3339Nano))
		}
		// A digest: the approval must not name the cases that keep the recording.
		version = "holds:" + crypto.SHA256Hex([]byte(standing.String()))
	}
	return a.decideHoldRelease(ctx, tenantID, r, sessionID, "the recording of session "+sessionID, version)
}

// PAMCaseSummary is one case in the list.
type PAMCaseSummary struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	State    string     `json:"state"`
	Lead     string     `json:"lead"`
	OpenedAt time.Time  `json:"opened_at"`
	ClosedAt *time.Time `json:"closed_at,omitempty"`
	Sessions int        `json:"sessions"`
	Member   bool       `json:"member"`
}

// PAMCaseList lists cases, newest first.
type PAMCaseList struct {
	Items     []PAMCaseSummary `json:"items"`
	Truncated bool             `json:"truncated"`
}

// PAMCasePerson is one role of one person.
type PAMCasePerson struct {
	Subject string    `json:"subject"`
	Role    string    `json:"role"`
	AddedBy string    `json:"added_by"`
	AddedAt time.Time `json:"added_at"`
	// CannotRead names, for a reviewer, what of the case's sessions they may not
	// read now. Without a session's recording (or, where there is none, its
	// record) they cannot close the case; a record alone is named in the export.
	CannotRead []string `json:"cannot_read,omitempty"`
}

// PAMCaseSession is one linked session as far as the reader may see it now.
type PAMCaseSession struct {
	ID          string     `json:"id"`
	LinkedBy    string     `json:"linked_by"`
	LinkedAt    time.Time  `json:"linked_at"`
	Withheld    string     `json:"withheld,omitempty"`
	TargetType  string     `json:"target_type,omitempty"`
	TargetID    string     `json:"target_id,omitempty"`
	Holder      string     `json:"holder,omitempty"`
	RequestedBy string     `json:"requested_by,omitempty"`
	Status      string     `json:"status,omitempty"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	Recording   string     `json:"recording,omitempty"`
	Held        bool       `json:"held,omitempty"`
	GatewayID   string     `json:"gateway_id,omitempty"`
}

// PAMCaseHold is what a case asked to keep and what is true of it now.
type PAMCaseHold struct {
	SessionID string    `json:"session_id"`
	State     string    `json:"state"`
	HeldNow   bool      `json:"held_now"`
	Meaning   string    `json:"meaning"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
}

// PAMCaseHoldList is the holds of a case.
type PAMCaseHoldList struct {
	Items []PAMCaseHold `json:"items"`
}

// PAMCaseEvidence is a verified recording of another installation.
type PAMCaseEvidence struct {
	ID             string    `json:"id"`
	InstallationID string    `json:"installation_id"`
	Installation   string    `json:"installation"`
	SessionID      string    `json:"session_id"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	StartedAt      time.Time `json:"started_at"`
	SealedAt       time.Time `json:"sealed_at"`
	Bytes          int64     `json:"bytes"`
	Chunks         int       `json:"chunks"`
	AddedBy        string    `json:"added_by"`
	AddedAt        time.Time `json:"added_at"`
}

// PAMCaseLook records who read what of a case, and what was refused them.
type PAMCaseLook struct {
	By      string    `json:"by"`
	What    string    `json:"what"`
	Read    []string  `json:"read"`
	Refused []string  `json:"refused"`
	At      time.Time `json:"at"`
}

// PAMCase is one case. An administrator outside its team reads only its header
// and team.
type PAMCase struct {
	ID            string            `json:"id"`
	Title         string            `json:"title"`
	State         string            `json:"state"`
	Revision      int64             `json:"revision"`
	Lead          string            `json:"lead"`
	OpenedBy      string            `json:"opened_by"`
	OpenedAt      time.Time         `json:"opened_at"`
	ClosedAt      *time.Time        `json:"closed_at,omitempty"`
	Member        bool              `json:"member"`
	Reason        string            `json:"reason,omitempty"`
	Finding       string            `json:"finding,omitempty"`
	Done          string            `json:"done,omitempty"`
	OpenItems     string            `json:"open_items,omitempty"`
	ReviewComment string            `json:"review_comment,omitempty"`
	ReopenReason  string            `json:"reopen_reason,omitempty"`
	ReviewedBy    string            `json:"reviewed_by,omitempty"`
	ReviewedAlone bool              `json:"single_operator_review,omitempty"`
	People        []PAMCasePerson   `json:"people"`
	Sessions      []PAMCaseSession  `json:"sessions"`
	Holds         []PAMCaseHold     `json:"holds"`
	Evidence      []PAMCaseEvidence `json:"evidence"`
	Looks         []PAMCaseLook     `json:"looks"`
	// What the caller may do now, so that only that is offered.
	MayChange       bool `json:"may_change"`
	MayManageTeam   bool `json:"may_manage_team"`
	MayReleaseHolds bool `json:"may_release_holds"`
	MayReviewAlone  bool `json:"may_review_alone"`
}

// PAMCaseTimelineItem is one line of a timeline, with where it comes from.
type PAMCaseTimelineItem struct {
	At        time.Time `json:"at"`
	Source    string    `json:"source"`
	Kind      string    `json:"kind"`
	SessionID string    `json:"session_id,omitempty"`
	Text      string    `json:"text"`
	By        string    `json:"by,omitempty"`
}

// PAMCaseTimeline is what one reader sees of what happened, and what is missing.
type PAMCaseTimeline struct {
	Items     []PAMCaseTimelineItem `json:"items"`
	Sessions  []PAMCaseSession      `json:"sessions"`
	LeftOut   []string              `json:"left_out"`
	Truncated bool                  `json:"truncated"`
}

// PAMCaseNote is a note with its circle of readers.
type PAMCaseNote struct {
	ID        string    `json:"id"`
	Body      string    `json:"body"`
	Author    string    `json:"author"`
	WholeTeam bool      `json:"whole_team"`
	Readers   []string  `json:"readers"`
	AddedAt   time.Time `json:"added_at"`
}

// PAMCaseNoteList is the notes the reader may read and how many others exist.
type PAMCaseNoteList struct {
	Items    []PAMCaseNote `json:"items"`
	Withheld int           `json:"withheld"`
}

// PAMCaseOpenRequest starts a case.
type PAMCaseOpenRequest struct {
	Title         string   `json:"title"`
	Reason        string   `json:"reason"`
	Lead          string   `json:"lead,omitempty"`
	Investigators []string `json:"investigators,omitempty"`
	Subjects      []string `json:"subjects,omitempty"`
}

// PAMCasePersonRequest gives or takes a role.
type PAMCasePersonRequest struct {
	Subject string `json:"subject"`
	Role    string `json:"role"`
	Remove  bool   `json:"remove,omitempty"`
}

// PAMCaseSessionRequest links a session.
type PAMCaseSessionRequest struct {
	SessionID string `json:"session_id"`
}

// PAMCaseEvidenceRequest brings a recording exported on another installation.
type PAMCaseEvidenceRequest struct {
	InstallationID    string            `json:"installation_id"`
	SessionID         string            `json:"session_id,omitempty"`
	Manifest          json.RawMessage   `json:"manifest,omitempty"`
	ManifestSignature string            `json:"manifest_signature"`
	Frames            []json.RawMessage `json:"frames"`
}

// PAMCaseLineRequest adds a line that a person writes.
type PAMCaseLineRequest struct {
	HappenedAt time.Time `json:"happened_at"`
	Text       string    `json:"text"`
}

// PAMCaseNoteRequest adds a note; no readers means the whole team.
type PAMCaseNoteRequest struct {
	Body    string   `json:"body"`
	Readers []string `json:"readers,omitempty"`
}

// PAMCaseSubmitRequest sends the finding to review.
type PAMCaseSubmitRequest struct {
	Finding   string `json:"finding"`
	Done      string `json:"done"`
	OpenItems string `json:"open_items"`
	Revision  int64  `json:"revision,omitempty"`
}

// PAMCaseReviewRequest closes or returns a case.
type PAMCaseReviewRequest struct {
	Accept         bool   `json:"accept"`
	Comment        string `json:"comment,omitempty"`
	Holds          string `json:"holds,omitempty"`
	SingleOperator bool   `json:"single_operator,omitempty"`
	Revision       int64  `json:"revision,omitempty"`
}

// PAMCaseReopenRequest opens a closed case again.
type PAMCaseReopenRequest struct {
	Reason string `json:"reason"`
}

// PAMCaseExport is a case for an auditor: a signed manifest and the document it
// names by digest.
type PAMCaseExport struct {
	Format   string   `json:"format"`
	Signed   string   `json:"signed"`
	Document string   `json:"document"`
	LeftOut  []string `json:"left_out"`
}

// PAMCaseChanged answers a change.
type PAMCaseChanged struct {
	ID string `json:"id"`
}

func (a *API) pamCaseHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.pamCases == nil {
			a.writeProblem(w, problem.New(http.StatusForbidden, PAMCasesUnlicensed))
			return
		}
		a.pamCases.ServePAMCases(a, op, w, r)
	}
}

const pamCasesPath = "/api/v1/access/cases"

func (a *API) pamCaseRoutes() []route {
	const base = pamCasesPath
	id := []param{pathUUID("id")}
	read := func(path, op, summary, res string, perm authz.Permission, query ...param) route {
		var params []param
		if path != "" {
			params = id
		}
		return route{method: "GET", path: base + path, opID: op, summary: summary, handler: a.pamCaseHandler(op), pathParams: params,
			query: query, resSchema: res, successCode: "200", perm: perm, sensitiveResponse: true}
	}
	change := func(method, path, op, summary, req, res, code string, perm authz.Permission, params []param, query ...param) route {
		return route{method: method, path: base + path, opID: op, summary: summary, handler: a.pamCaseHandler(op), pathParams: params,
			query: query, reqSchema: req, resSchema: res, successCode: code, mutation: true, perm: perm}
	}
	one := param{name: "session_id", typ: "string", desc: "only this session (default: every session of the case)"}
	export := read("/{id}/export", "exportPAMCase", "Export a case for an auditor: signed, with what was left out and why; it verifies offline", "PAMCaseExport", authz.RecordingsExport,
		param{name: "recipient", typ: "string", desc: "who the export is for; it holds only the notes that you and they may both read"})
	return []route{
		read("", "listPAMCases", "List the cases for privileged access that you take part in or look after", "PAMCaseList", authz.RecordingsRead),
		change("POST", "", "openPAMCase", "Open a case with a title, a reason, a lead, investigators and the people it looks into", "PAMCaseOpenRequest", "PAMCaseChanged", "201", authz.RecordingsExport, nil),
		read("/{id}", "getPAMCase", "Get a case: team, sessions as you may see them now, holds and the latest looks", "PAMCase", authz.RecordingsRead),
		change("POST", "/{id}/people", "setPAMCasePerson", "Give a person a role in a case, or take it away", "PAMCasePersonRequest", "PAMCaseChanged", "200", authz.RecordingsRead, id),
		change("POST", "/{id}/sessions", "linkPAMCaseSession", "Add a session to a case; it gives nobody access", "PAMCaseSessionRequest", "PAMCaseChanged", "200", authz.RecordingsRead, id),
		change("DELETE", "/{id}/sessions/{session}", "unlinkPAMCaseSession", "Take a session out of a case", "", "PAMCaseChanged", "200", authz.RecordingsRead, []param{pathUUID("id"), pathUUID("session")}),
		change("POST", "/{id}/evidence", "addPAMCaseEvidence", "Add a recording exported on another registered installation, after its signature and content are checked", "PAMCaseEvidenceRequest", "PAMCaseChanged", "200", authz.RecordingsRead, id),
		read("/{id}/timeline", "getPAMCaseTimeline", "Get what happened in order, with the source of each line, as far as your rights of this moment reach; the look is recorded", "PAMCaseTimeline", authz.RecordingsRead,
			param{name: "output", typ: "boolean", desc: "also read what the terminals and databases answered"}),
		change("POST", "/{id}/lines", "addPAMCaseLine", "Add a timeline line, marked as yours", "PAMCaseLineRequest", "PAMCaseChanged", "200", authz.RecordingsRead, id),
		read("/{id}/notes", "listPAMCaseNotes", "Get the notes whose circle of readers holds you", "PAMCaseNoteList", authz.RecordingsRead),
		change("POST", "/{id}/notes", "addPAMCaseNote", "Add a note for the team or for named readers", "PAMCaseNoteRequest", "PAMCaseChanged", "200", authz.RecordingsRead, id),
		change("POST", "/{id}/holds", "holdPAMCaseRecordings", "Place the legal hold on the recordings of a case", "", "PAMCaseHoldList", "200", authz.RecordingsExport, id, one),
		change("DELETE", "/{id}/holds", "releasePAMCaseHolds", "Release the legal holds that a case placed", "", "PAMCaseHoldList", "200", authz.RecordingsExport, id, one,
			param{name: "reason", typ: "string", desc: "why the holds end; needed where a second person decides"}),
		change("POST", "/{id}/submit", "submitPAMCase", "Send the finding, what was done and what stays open to review", "PAMCaseSubmitRequest", "PAMCaseChanged", "200", authz.RecordingsRead, id),
		change("POST", "/{id}/review", "reviewPAMCase", "Close a case or return it, as somebody who did not investigate it", "PAMCaseReviewRequest", "PAMCaseChanged", "200", authz.RecordingsRead, id),
		change("POST", "/{id}/reopen", "reopenPAMCase", "Open a closed case again, with a reason", "PAMCaseReopenRequest", "PAMCaseChanged", "200", authz.RecordingsRead, id),
		export,
	}
}

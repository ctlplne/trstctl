// SPDX-License-Identifier: BUSL-1.1

package ticketintake

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/itsm"
)

// P13-L1: every trstctl decision on a request that ServiceNow intake opened
// is written back to its ticket as a work note — approved, denied, canceled,
// expired, issued. A relay adds the note with the intake schedule's token
// redeemed for that one attempt; the note carries a marker so that reading
// the ticket first makes a replayed job add nothing.

// NoteJobKind is the relay job kind that adds one work note.
const NoteJobKind = "ticket.note"

// MaxNoteText bounds a note's text.
const MaxNoteText = 2000

// NoteIntent is one work note on one ServiceNow ticket.
type NoteIntent struct {
	Schedule       string `json:"schedule,omitempty"`
	ConfigRevision string `json:"config_revision,omitempty"`
	NoteID         string `json:"note_id"`
	InstanceURL    string `json:"instance_url"`
	TokenRef       string `json:"token_ref"`
	SNTable        string `json:"sn_table"`
	SourceRef      string `json:"source_ref"`
	Text           string `json:"text"`
	// MarkerNonce is 32 random hex characters chosen when the note is queued
	// (M0025). The note's marker carries it, so a marker planted on the
	// ticket by someone who can compute NoteID does not match. Notes queued
	// before it existed have none and keep the old marker.
	MarkerNonce string `json:"marker_nonce,omitempty"`
}

// NoteReport is what the relay returns: whether it added the note or found it
// already there.
type NoteReport struct {
	Schedule   string    `json:"schedule,omitempty"`
	NoteID     string    `json:"note_id"`
	Outcome    string    `json:"outcome"`
	ObservedAt time.Time `json:"observed_at"`
}

// Note outcomes.
const (
	NoteAdded   = "added"
	NotePresent = "present"
)

// NoteID names one decision's note: the same request and decision always
// give the same note.
func NoteID(tenantID, requestID, decision string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("ticket-note\x00"+tenantID+"\x00"+requestID+"\x00"+decision)).String()
}

// NoteSafeText makes text that came from outside trstctl (a ticket's subject,
// a decider's reason) safe to put in a work note (M0025): control characters
// other than a newline become spaces, so one stray tab cannot make the note
// fail validation and vanish, and the "[trstctl note" marker the relay uses
// to recognize its own notes cannot be planted.
func NoteSafeText(text string) string {
	text = strings.Map(func(r rune) rune {
		if r != '\n' && unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	const marker = "[trstctl note"
	for {
		i := strings.Index(strings.ToLower(text), marker)
		if i < 0 {
			return strings.TrimSpace(text)
		}
		text = text[:i] + "(trstctl note" + text[i+len(marker):]
	}
}

// NoteMarker is what a note queued without a nonce ends with.
func NoteMarker(noteID string) string {
	return "[trstctl note " + noteID + "]"
}

// IntentMarker is what this intent's note ends with, and what the relay looks
// for: the note ID and, when the intent has one, its unguessable nonce.
func IntentMarker(intent NoteIntent) string {
	if intent.MarkerNonce == "" {
		return NoteMarker(intent.NoteID)
	}
	return "[trstctl note " + intent.NoteID + " " + intent.MarkerNonce + "]"
}

func validMarkerNonce(nonce string) bool {
	if nonce == "" {
		return true
	}
	if len(nonce) != 32 {
		return false
	}
	for _, r := range nonce {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// ValidateNoteIntent checks a work note's durable intent.
func ValidateNoteIntent(intent NoteIntent) error {
	if !ValidScheduleName(intent.Schedule) {
		return errors.New("ticket note: schedule must contain 1-40 lowercase letters, digits, underscores or hyphens")
	}
	if parsed, err := uuid.Parse(intent.NoteID); err != nil || parsed == uuid.Nil {
		return errors.New("ticket note: note_id must be a non-zero UUID")
	}
	if !validMarkerNonce(intent.MarkerNonce) {
		return errors.New("ticket note: marker_nonce must be 32 lowercase hex characters")
	}
	if !allowedTables[strings.TrimSpace(intent.SNTable)] {
		return errors.New("ticket note: table is not request-shaped")
	}
	if !ValidSourceRef(intent.SourceRef) || strings.ContainsAny(intent.SourceRef, ":.") {
		return errors.New("ticket note: source_ref must be a ServiceNow sys_id")
	}
	if !strings.HasPrefix(strings.TrimSpace(intent.TokenRef), "secret://") {
		return errors.New("ticket note: token_ref must be a secret:// reference")
	}
	text := strings.TrimSpace(intent.Text)
	if text == "" || len(text) > MaxNoteText || strings.IndexFunc(text, func(r rune) bool { return unicode.IsControl(r) && r != '\n' }) >= 0 {
		return fmt.Errorf("ticket note: text must be 1-%d printable characters", MaxNoteText)
	}
	return nil
}

// NoteEndpoints are the one GET (the ticket's work notes, to find the marker)
// and the one PATCH (the note) a work note makes.
func NoteEndpoints(intent NoteIntent) (read, write string, err error) {
	if err := ValidateNoteIntent(intent); err != nil {
		return "", "", err
	}
	base, err := url.Parse(strings.TrimSpace(intent.InstanceURL))
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil {
		return "", "", errors.New("ticket note: instance URL must be absolute")
	}
	if err := RequireHTTPS(base); err != nil {
		return "", "", err
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/now/table/" + strings.TrimSpace(intent.SNTable) + "/" + url.PathEscape(intent.SourceRef)
	base.RawQuery, base.Fragment = "", ""
	write = base.String()
	q := url.Values{}
	q.Set("sysparm_fields", "work_notes")
	q.Set("sysparm_display_value", "true")
	q.Set("sysparm_exclude_reference_link", "true")
	base.RawQuery = q.Encode()
	return base.String(), write, nil
}

// NoteBody is the PATCH body: the note's text and its marker as a work note.
func NoteBody(intent NoteIntent) ([]byte, error) {
	if err := ValidateNoteIntent(intent); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"work_notes": itsm.PlainNotes(strings.TrimSpace(intent.Text)) + "\n" + IntentMarker(intent)})
}

// NoteAlreadyPresent reports whether a ticket's work notes, as the read returned
// them, already hold this intent's note. Only the full marker counts, nonce
// included, so a planted marker for a predictable note ID does not (M0025).
func NoteAlreadyPresent(readBody []byte, intent NoteIntent) (bool, error) {
	var payload struct {
		Result struct {
			WorkNotes string `json:"work_notes"`
		} `json:"result"`
	}
	if err := json.Unmarshal(readBody, &payload); err != nil {
		return false, fmt.Errorf("ticket note: parse ServiceNow response: %w", err)
	}
	return strings.Contains(payload.Result.WorkNotes, IntentMarker(intent)), nil
}

// ValidateNoteReport checks a relay's report against its durable intent.
func ValidateNoteReport(intent NoteIntent, report NoteReport) error {
	if err := ValidateNoteIntent(intent); err != nil {
		return err
	}
	if report.NoteID != intent.NoteID || ScheduleName(report.Schedule) != ScheduleName(intent.Schedule) || report.ObservedAt.IsZero() {
		return errors.New("ticket note: the report is for another note")
	}
	if report.Outcome != NoteAdded && report.Outcome != NotePresent {
		return errors.New("ticket note: the report's outcome is neither added nor present")
	}
	return nil
}

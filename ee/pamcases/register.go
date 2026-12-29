// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package pamcases is the investigation of privileged access as a case: who
// looks into what, which sessions belong to it, what happened in order, notes
// for a named circle, preservation of recordings, a review by somebody else and
// a signed export for an auditor.
//
// A case gives nobody a right. Each look at a session asks for the right to
// that session at that moment and is recorded. Opening, replaying, verifying,
// exporting and holding one recording need neither a case nor a license.
package pamcases

import (
	"embed"
	"io/fs"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/store"
)

//go:embed migrations/*.sql
var migrations embed.FS

// MigrationsFS returns the package's tables.
func MigrationsFS() fs.FS { return migrations }

// The columns that name a person or hold what somebody wrote, so that erasing a
// person reaches them; and the text of the events that only the circle of a case
// may read, which the audit view withholds.
func init() {
	store.RegisterPersonColumns(
		[]string{"pam_cases.opened_by", "pam_cases.reviewed_by", "pam_case_people.subject", "pam_case_people.added_by",
			"pam_case_sessions.holder", "pam_case_sessions.requester", "pam_case_sessions.linked_by",
			"pam_case_evidence.added_by", "pam_case_lines.author", "pam_case_notes.author", "pam_case_note_readers.reader",
			"pam_case_holds.set_by", "pam_case_looks.who"},
		[]string{"pam_cases.title", "pam_cases.reason", "pam_cases.finding", "pam_cases.done_text", "pam_cases.open_items",
			"pam_cases.review_comment", "pam_cases.reopen_reason", "pam_case_lines.body", "pam_case_notes.body",
			"pam_case_evidence.lines"})
	// The team reads of a case in the case. The counts of an export about a person
	// would tell the person it looks into that there is one.
	store.RegisterUncountedPersonTables("pam_cases", "pam_case_people", "pam_case_sessions", "pam_case_evidence", "pam_case_lines",
		"pam_case_notes", "pam_case_note_readers", "pam_case_holds", "pam_case_looks")
	// The audit view says that something was done, when and by whom, and never to
	// which case, session or person.
	for _, eventType := range eventTypes {
		audit.RegisterWithheldFields(eventType, "case_id", "command_id")
	}
	audit.RegisterWithheldFields(EventReviewed, "unseen")
	for eventType, fields := range map[string][]string{
		EventOpened:          {"title", "reason", "subjects"},
		EventPersonSet:       {"person", "role"},
		EventSessionLinked:   {"session_id", "holder", "requester"},
		EventSessionUnlinked: {"session_id"},
		EventHoldSet:         {"session_id"},
		EventLooked:          {"look_id", "what", "read", "refused"},
		EventEvidenceAdded:   {"lines"},
		EventLineAdded:       {"text"},
		EventNoteAdded:       {"body", "readers"},
		EventSubmitted:       {"finding", "done", "open_items"},
		EventReviewed:        {"comment"},
		EventReopened:        {"reason"},
	} {
		audit.RegisterWithheldFields(eventType, fields...)
	}
}

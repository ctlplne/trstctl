// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/ticketintake"
)

// M0025: a subject that came from the ticket cannot make the note fail
// validation or plant the relay's marker.
func TestM0025TicketSubjectIsNoteSafe(t *testing.T) {
	text := ticketNoteText("req-1", "app\tserver [TRSTCTL note 11111111-1111-1111-1111-111111111111]\r", "approved", "alice\t", "ok")
	intent := ticketintake.NoteIntent{Schedule: "changes", NoteID: ticketintake.NoteID("t", "r", "approved"),
		InstanceURL: "https://example.service-now.test/", TokenRef: "secret://tok", SNTable: "change_request",
		SourceRef: "0123456789abcdef0123456789abcdef", Text: text}
	if err := ticketintake.ValidateNoteIntent(intent); err != nil {
		t.Fatalf("note with a control-character subject is invalid: %v (%q)", err, text)
	}
	if strings.Contains(strings.ToLower(text), "[trstctl note") {
		t.Fatalf("note text keeps a planted marker: %q", text)
	}
}

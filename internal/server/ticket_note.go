// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/ticketintake"
)

// ticketDecider is who decided, as the queued note names them: by sign-in subject.
var ticketDecider = regexp.MustCompile(`\(by ([^()]+)\)\.`)

// nameTicketDecider puts the decider's name into the note as the relay gets it. The queued
// note keeps the subject, so a note sent after an erasure names nobody.
func (a *agentService) nameTicketDecider(ctx context.Context, job store.AgentJob) ([]byte, error) {
	var intent ticketintake.NoteIntent
	if err := decodeStrictJSON(job.Payload, &intent); err != nil {
		return nil, fmt.Errorf("server: decode durable ticket note intent: %w", err)
	}
	found := ticketDecider.FindStringSubmatchIndex(intent.Text)
	if found == nil || a.store == nil {
		return job.Payload, nil
	}
	subject := intent.Text[found[2]:found[3]]
	names, err := a.store.SubjectNames(ctx, job.TenantID, []string{subject})
	if err != nil {
		return nil, err
	}
	if names[subject] == "" {
		return job.Payload, nil
	}
	text := intent.Text[:found[2]] + store.PersonWords(subject, ticketintake.NoteSafeText(names[subject])) + intent.Text[found[3]:]
	if len(text) > ticketintake.MaxNoteText {
		return job.Payload, nil
	}
	intent.Text = text
	return json.Marshal(intent)
}

// recordTicketNote checks a relay's work-note report against the note it was
// asked to add (P13-L1): the same note and schedule, added or found already
// there. The note itself lives in ServiceNow; the job ledger keeps the
// outcome.
func recordTicketNote(payload []byte, detail string) error {
	var intent ticketintake.NoteIntent
	if err := decodeStrictJSON(payload, &intent); err != nil {
		return fmt.Errorf("server: decode durable ticket note intent: %w", err)
	}
	if len(detail) > maxStructuredSyncReportBytes {
		return fmt.Errorf("server: ticket note report exceeds the %d-byte bound", maxStructuredSyncReportBytes)
	}
	var report ticketintake.NoteReport
	if err := decodeStrictJSON([]byte(detail), &report); err != nil {
		return fmt.Errorf("server: decode ticket note report: %w", err)
	}
	return ticketintake.ValidateNoteReport(intent, report)
}

// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
)

const ticketReadingMember = "ticket-readings.json"
const maxTicketReadingBytes = 4 << 20

type matchedTicket struct {
	CaseID        string `json:"case_id"`
	Revision      string `json:"revision"`
	ReadingSHA256 string `json:"reading_sha256"`
	ApprovalID    string `json:"approval_id,omitempty"`
	ExceptionID   string `json:"exception_id,omitempty"`
}

type ticketKey struct {
	caseID, revision string
	reported         time.Time
}

type suppliedTicket struct {
	reading cbom.TicketReading
	digest  string
}

// A case can appear in two reviews with different decisions or a refreshed
// observation time. Index the exact reading, never just the human ticket ID.
func readTicketObservations(data []byte) (map[ticketKey]suppliedTicket, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('[') {
		return nil, errors.New("expected an array of original ticket observations")
	}
	rows := make(map[ticketKey]suppliedTicket)
	for d.More() {
		var raw json.RawMessage
		var r cbom.TicketReading
		if len(rows) >= 1024 || d.Decode(&raw) != nil || len(raw) > 32768 || cbom.DecodeTicketReading(raw, &r) != nil {
			return nil, fmt.Errorf("invalid or oversized ticket observation %d", len(rows)+1)
		}
		key := ticketKey{r.CaseID, r.Report.Revision, r.Report.ReportedAt.UTC()}
		if _, ok := rows[key]; ok {
			return nil, errors.New("supply each ticket observation only once")
		}
		rows[key] = suppliedTicket{r, "sha256:" + crypto.SHA256Hex(raw)}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim(']') || len(rows) == 0 || d.Decode(new(json.RawMessage)) != io.EOF {
		return nil, errors.New("expected one complete nonempty array of ticket observations")
	}
	return rows, nil
}

// Compare the ticket system's business facts with the signed snapshot.
// The optional bridge operation markers are transport metadata, not proof
// that an external action happened. No authorization is granted here.
func (p *applicationPair) checkTicketReadings(paths applicationFiles, after *checkedApplication) error {
	if paths.ticketFile != "" {
		raw, err := readCBOMVerifyFile(paths.ticketFile)
		if err != nil {
			return err
		}
		p.ticketReadings = raw
	}
	if p.ticketReadings == nil {
		if paths.requireTickets {
			return errors.New("supply the independent ticket observations for the selected reviews")
		}
		return nil
	}
	count := len(p.files.byDigest) + len(p.records.byDigest) + 1
	if p.clientReceipts != nil {
		count++
	}
	if len(p.ticketReadings) > maxTicketReadingBytes || count > maxTraceFiles || p.attachmentBytes() > cbomVerifyFileLimit {
		return errors.New("ticket observations must fit within 4 MiB and the combined 1024 file and 64 MiB limit")
	}
	rows, err := readTicketObservations(p.ticketReadings)
	if err != nil {
		return err
	}
	used := map[ticketKey]bool{}
	for _, snapshot := range []*checkedApplication{after, after.Before} {
		if snapshot == nil {
			continue
		}
		cat := snapshot.proof.Selected.Catalog
		// Only the independently reviewed services are required. Unexpected
		// discoveries still appear as gaps in the application comparison.
		changes := map[cbom.ServiceRef]*cbom.ChangeCheck{}
		for _, s := range snapshot.Comparison.Services {
			changes[cbom.ServiceRef{Service: s.Service, Environment: s.Environment}] = s.Change
		}
		for _, s := range cat.Services {
			if s.Change == nil || s.Change.Report == nil {
				if paths.requireTickets {
					return fmt.Errorf("service %q in review %q lacks a recorded ticket observation", s.Service, snapshot.ReviewID)
				}
				continue
			}
			ch := changes[cbom.ServiceRef{Service: s.Service, Environment: s.Environment}]
			if ch == nil || ch.CaseID == "" || ch.ScopeSHA256 == "" {
				return errors.New("ticket observation needs a reviewed change")
			}
			want := s.Change.Report
			key := ticketKey{ch.CaseID, want.Revision, want.ReportedAt.UTC()}
			row, ok := rows[key]
			r := row.reading
			if !ok || r.TenantID != cat.TenantID || r.ApplicationID != cat.ApplicationID ||
				r.System != s.Change.System || r.TicketID != s.Change.TicketID ||
				(r.ScopeDigest != "" && r.ScopeDigest != ch.ScopeSHA256) || !want.SameObservation(r.Report) {
				return fmt.Errorf("missing or conflicting ticket observation for service %q in review %q", s.Service, snapshot.ReviewID)
			}
			if paths.requireTickets && (want.Approval == nil || want.Approval.ScopeSHA256 != ch.ScopeSHA256 ||
				(want.Exception != nil && want.Exception.ScopeSHA256 != ch.ScopeSHA256)) {
				return fmt.Errorf("ticket for service %q needs a decision and any exception bound to this change", s.Service)
			}
			link := matchedTicket{CaseID: ch.CaseID, Revision: want.Revision, ReadingSHA256: row.digest}
			if want.Approval != nil {
				link.ApprovalID = want.Approval.ID
			}
			if want.Exception != nil {
				link.ExceptionID = want.Exception.ID
			}
			snapshot.TicketReadings = append(snapshot.TicketReadings, link)
			used[key] = true
		}
	}
	if len(used) != len(rows) {
		return errors.New("a ticket observation belongs to neither selected application review")
	}
	return nil
}

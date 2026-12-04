// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/ticketintake"
)

// queueTicketNoteTx writes a decision on a request ServiceNow intake opened
// back to its ticket as a work note (P13-L1): approved, denied, canceled,
// expired and issued each queue one note through the exact source that opened
// the request, in the decision's own projection transaction. Requests with no
// bound source or whose opening schedule was removed or repointed queue nothing.
func (p *Projector) queueTicketNoteTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, decision string) error {
	req, found, err := p.store.IssuanceRequestTx(ctx, tx, tenantID, requestID)
	if err != nil || !found || req.Origin != ticketintake.SystemServiceNow {
		return err
	}
	table, sysID, ok := strings.Cut(req.TicketRef, ":")
	if !ok || table == "" || sysID == "" {
		return nil
	}
	name, ok := ticketintake.SourceSchedule(req.TicketSource, ticketintake.SystemServiceNow)
	if !ok {
		return nil
	}
	sched, found, err := p.store.ServiceNowIntakeScheduleForSourceTx(ctx, tx, tenantID, table, name)
	if err != nil || !found {
		return err
	}
	source, err := ticketintake.SourceIdentity(sched.System, sched.Name, sched.InstanceURL)
	if err != nil || source != req.TicketSource {
		// A missing or changed endpoint cannot receive this request's note.
		// The decision still commits; the operator can inspect the request.
		return nil
	}
	// M0025: the marker carries a nonce nobody outside the queued job sees, so
	// a marker planted on the ticket for this predictable note ID does not make
	// the relay skip the note. The outbox keeps the first queued payload.
	nonce, err := crypto.RandomBytes(16)
	if err != nil {
		return err
	}
	intent := ticketintake.NoteIntent{MarkerNonce: hex.EncodeToString(nonce), Schedule: sched.Name, ConfigRevision: sched.ConfigRevision, NoteID: ticketintake.NoteID(tenantID, req.ID, decision),
		InstanceURL: sched.InstanceURL, TokenRef: sched.TokenRef, SNTable: table, SourceRef: sysID,
		Text: ticketNoteText(req.ID, req.Subject, decision, req.DecidedBy, req.DecisionReason)}
	if verr := ticketintake.ValidateNoteIntent(intent); verr != nil {
		// A ticket ref or schedule that cannot carry a note gets none. The
		// decision still commits, and the gap is logged with ids only, not
		// the note's text (M0025).
		slog.Warn("ticket work note not queued: intent is invalid",
			"tenant_id", tenantID, "request_id", req.ID, "decision", decision, "reason", verr.Error())
		return nil
	}
	payload, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	return p.store.QueueTicketNoteTx(ctx, tx, tenantID, intent.NoteID, payload)
}

// ticketNoteText is a decision as the ticket's work note says it.
func ticketNoteText(requestID, subject, decision, decidedBy, reason string) string {
	// The subject came from the ticket and the actor and reason from people:
	// none may carry control characters or a planted note marker (M0025).
	subject, decidedBy, reason = ticketintake.NoteSafeText(subject), ticketintake.NoteSafeText(decidedBy), ticketintake.NoteSafeText(reason)
	text := ""
	switch decision {
	case "approved":
		text = fmt.Sprintf("trstctl approved certificate request %s for %s (by %s).", requestID, subject, decidedBy)
	case "denied":
		text = fmt.Sprintf("trstctl denied certificate request %s for %s (by %s).", requestID, subject, decidedBy)
	case "cancelled":
		text = fmt.Sprintf("Certificate request %s for %s was canceled in trstctl by its requester.", requestID, subject)
	case "expired":
		text = fmt.Sprintf("Certificate request %s for %s expired in trstctl without a decision.", requestID, subject)
	case "issued":
		return boundNoteText(fmt.Sprintf("trstctl issued the certificate for request %s (%s).", requestID, subject))
	default:
		text = fmt.Sprintf("Certificate request %s for %s is now %s in trstctl.", requestID, subject, decision)
	}
	if reason = strings.TrimSpace(reason); reason != "" && decision != "expired" {
		if len(reason) > 500 {
			reason = reason[:500]
		}
		text += " Reason: " + reason
	}
	return boundNoteText(text)
}

// boundNoteText keeps a note within MaxNoteText on a rune boundary, so a long
// ticket subject cannot make the note fail validation and vanish (M0025).
func boundNoteText(text string) string {
	if len(text) <= ticketintake.MaxNoteText {
		return text
	}
	cut := ticketintake.MaxNoteText
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

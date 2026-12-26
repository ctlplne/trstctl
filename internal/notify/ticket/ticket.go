// SPDX-License-Identifier: BUSL-1.1

// Package ticket is the notification channel that keeps one ServiceNow or Jira
// ticket for one case: an ending certificate, a failing renewal, or an endpoint
// that serves the wrong certificate. A later notice of the same case adds a note
// when the case got worse; the control plane closes the ticket when the case is
// over. Which ticket a case has is recorded by the Ledger, and a ticket whose
// create was not answered is found again by its marker, so retries and restarts
// open no second one.
package ticket

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/itsm"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// JiraSearchLag is how long after a create of unknown outcome Jira's search may
// not list the issue yet; no second create is sent within it. Tests shorten it.
var JiraSearchLag = 15 * time.Second

// Action is what one notice does about its case's ticket.
type Action int

// The actions.
const (
	Nothing Action = iota // the ticket already says this
	Create
	AddNote
	Busy // another notice of the case is opening the ticket
)

// Claim is one notice about a case.
type Claim struct {
	ChannelID, System, CaseKey, AlertRef string
	CertificateID, Summary, Severity     string
	// Mark grows as the case gets worse.
	Mark int64
}

// Decision is the Ledger's answer to a Claim.
type Decision struct {
	Action     Action
	TicketID   string
	ExternalID string
	System     string
}

// Ledger records the tickets of a tenant.
type Ledger interface {
	ClaimCaseTicket(ctx context.Context, tenantID string, c Claim) (Decision, error)
	RecordTicketStep(ctx context.Context, tenantID string, step projections.ITSMTicketRecorded) error
}

// Notifier is one tenant's ServiceNow or Jira channel for one delivery.
type Notifier struct {
	id      string
	conn    itsm.Conn
	ledger  Ledger
	release func()
}

// New returns the channel. endpoint is the instance or project address; credential
// is borrowed until Release.
func New(id, system, endpoint string, credential []byte, client itsm.Doer, ledger Ledger, release func()) (*Notifier, error) {
	conn, err := ParseEndpoint(system, endpoint)
	if err != nil {
		return nil, err
	}
	if len(credential) == 0 {
		return nil, errors.New(system + ": a credential reference is required and none resolved")
	}
	if ledger == nil || client == nil {
		return nil, errors.New(system + ": ticket channels are not available here")
	}
	conn.Credential, conn.Client = credential, client
	return &Notifier{id: id, conn: conn, ledger: ledger, release: release}, nil
}

var projectKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// ParseEndpoint reads where tickets go from a channel's address. ServiceNow: the
// instance address, or one that ends in /api/now/table/<table>. Jira: the project's
// address, https://site/projects/KEY, with ?issuetype= for another type than Task.
func ParseEndpoint(system, endpoint string) (itsm.Conn, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return itsm.Conn{}, errors.New(system + ": the endpoint is not a usable address")
	}
	conn := itsm.Conn{System: system}
	path := strings.TrimRight(u.Path, "/")
	switch system {
	case itsm.ServiceNow:
		conn.Table = "incident"
		if prefix, table, ok := strings.Cut(path, "/api/now/table/"); ok {
			path, conn.Table = prefix, table
		}
		if u.RawQuery != "" || (conn.Table != "incident" && conn.Table != "change_request" && conn.Table != "sc_task") {
			return conn, errors.New("servicenow: use the instance address, or one ending in /api/now/table/incident, change_request or sc_task")
		}
	case itsm.Jira:
		at := strings.LastIndex(path, "/")
		if at < 0 {
			return conn, errJiraEndpoint
		}
		path, conn.Project = path[:at], path[at+1:]
		var found bool
		for _, suffix := range []string{"/projects", "/browse"} {
			if rest, ok := strings.CutSuffix(path, suffix); ok {
				path, found = rest, true
				break
			}
		}
		if !found || !projectKey.MatchString(conn.Project) {
			return conn, errJiraEndpoint
		}
		conn.IssueType = u.Query().Get("issuetype")
	default:
		return conn, fmt.Errorf("unknown ticket system %q", system)
	}
	conn.BaseURL = u.Scheme + "://" + u.Host + path
	return conn, nil
}

var errJiraEndpoint = errors.New("jira: use the project's address, such as https://your-site.atlassian.net/projects/SEC")

// Name implements notify.Notifier.
func (n *Notifier) Name() string { return n.id }

// Conn is the system the channel reaches, for work on a ticket it opened.
func (n *Notifier) Conn() itsm.Conn { return n.conn }

// Release drops the credential.
func (n *Notifier) Release() {
	if n.release != nil {
		n.release()
		n.release = nil
	}
}

// Carries reports whether the alert is about a case that a ticket can follow.
func (n *Notifier) Carries(a notify.Alert) bool { return caseKey(a) != "" }

func caseKey(a notify.Alert) string {
	switch {
	case a.Kind == notify.KindCertificateExpiry && a.CertificateID != "" && a.Recipient == nil:
		return "certificate:" + a.CertificateID
	case a.Kind == notify.KindRenewalFailed && a.IdentityID != "":
		return "renewal:" + a.IdentityID
	case (a.Kind == notify.KindEndpointVerificationFailed || a.Kind == notify.KindEndpointUnreachable) && a.EndpointAddress != "":
		return "endpoint:" + a.Vantage + "|" + a.EndpointAddress
	case a.Kind == notify.KindNotificationChannelTest:
		return "test:" + a.OperationID
	}
	return ""
}

// mark orders the notices of one case: severity first, then how far it has gone.
func mark(a notify.Alert) int64 {
	rank := int64(1)
	switch a.Severity {
	case notify.AlertSeverityWarning:
		rank = 2
	case notify.AlertSeverityCritical:
		rank = 3
	}
	progress := int64(a.RenewalAttempt)
	if a.ThresholdDays != nil {
		progress = max(0, 100000-int64(*a.ThresholdDays))
	}
	return rank*1_000_000 + progress
}

// Notify implements notify.Notifier.
func (n *Notifier) Notify(ctx context.Context, a notify.Alert) error {
	return n.NotifyDelivery(ctx, a, notify.NotificationDeliveryReceipt{
		NotificationKeyDigest: a.OperationID + "\x00" + notify.FormatMessage(a)})
}

// NotifyDelivery implements notify.DeliveryNotifier: the receipt names the notice,
// so that its retry is the same notice.
func (n *Notifier) NotifyDelivery(ctx context.Context, a notify.Alert, receipt notify.NotificationDeliveryReceipt) error {
	key := caseKey(a)
	if key == "" {
		return nil
	}
	ref := itsm.Marker(a.TenantID, receipt.NotificationKeyDigest)
	claim := Claim{ChannelID: n.id, System: n.conn.System, CaseKey: key, AlertRef: ref,
		CertificateID: a.CertificateID, Severity: a.Severity, Mark: mark(a), Summary: summary(a)}
	decision, err := n.ledger.ClaimCaseTicket(ctx, a.TenantID, claim)
	if err != nil {
		return err
	}
	switch decision.Action {
	case Create:
		return n.create(ctx, a, claim, decision)
	case AddNote:
		return n.note(ctx, a, claim, decision)
	case Busy:
		return notify.Settled(errors.New(n.conn.System + ": an earlier attempt may still open the ticket of this case; this notice is tried again"))
	default:
		return nil
	}
}

func summary(a notify.Alert) string {
	if a.Kind == notify.KindNotificationChannelTest {
		return "trstctl test ticket"
	}
	line, _, _ := strings.Cut(notify.FormatMessage(a), "\n")
	return itsm.OneLine("trstctl: "+line, 160)
}

func description(a notify.Alert) string {
	text := notify.FormatMessage(a) + "\n\ntrstctl opened this ticket and closes it when the case ends."
	if a.Kind == notify.KindNotificationChannelTest {
		text = "A test from trstctl. It is closed right away."
	}
	if a.PoweredBy != "" {
		text += "\n\n" + a.PoweredBy
	}
	return text
}

func priority(severity string) string {
	switch severity {
	case notify.AlertSeverityCritical:
		return "1"
	case notify.AlertSeverityWarning:
		return "2"
	}
	return "3"
}

func (n *Notifier) create(ctx context.Context, a notify.Alert, claim Claim, d Decision) error {
	marker := itsm.Marker(a.TenantID, d.TicketID)
	rec, found, err := n.conn.Find(ctx, marker)
	if err != nil {
		return n.failure(err)
	}
	if !found {
		rec, err = n.conn.Open(ctx, marker, itsm.Ticket{Summary: claim.Summary, Description: description(a),
			Category: "security", Urgency: priority(a.Severity), Impact: priority(a.Severity)})
		if err != nil {
			return n.failure(err)
		}
	}
	// The new issue's status is not part of Jira's answer.
	if rec.ID != "" && rec.State == "" {
		if read, readErr := n.conn.Read(ctx, rec.ID); readErr == nil {
			rec.Number, rec.State = first(rec.Number, read.Number), read.State
		}
	}
	step := projections.ITSMTicketRecorded{TicketID: d.TicketID, System: n.conn.System, Step: store.ITSMStepOpened,
		ChannelID: n.id, CertificateID: claim.CertificateID, Summary: claim.Summary, Source: "channel",
		URL: hostOf(n.conn.BaseURL), Table: n.conn.Table, ExternalID: rec.ID, Number: rec.Number, State: rec.State}
	if err := n.ledger.RecordTicketStep(ctx, a.TenantID, step); err != nil {
		return err
	}
	if a.Kind != notify.KindNotificationChannelTest {
		return nil
	}
	return n.endTest(ctx, a.TenantID, d.TicketID, rec)
}

// endTest closes the test ticket, which also proves that the account may close one.
func (n *Notifier) endTest(ctx context.Context, tenantID, ticketID string, rec itsm.Record) error {
	if rec.ID == "" {
		return errors.New(n.conn.System + ": the answer to the create named no ticket")
	}
	closed, err := n.conn.Close(ctx, rec.ID, "trstctl test ticket", "")
	if err != nil {
		return n.failure(err)
	}
	for _, step := range []string{store.ITSMStepClosed, store.ITSMStepEnded} {
		if err := n.ledger.RecordTicketStep(ctx, tenantID, projections.ITSMTicketRecorded{TicketID: ticketID,
			System: n.conn.System, Step: step, State: closed.State}); err != nil {
			return err
		}
	}
	return nil
}

func (n *Notifier) note(ctx context.Context, a notify.Alert, claim Claim, d Decision) error {
	if d.System != n.conn.System || d.ExternalID == "" {
		return nil // the system gave no ID for this ticket, so it cannot be written to
	}
	if err := n.conn.Note(ctx, d.ExternalID, claim.AlertRef, "The case got worse.\n"+notify.FormatMessage(a)); err != nil {
		return n.failure(err)
	}
	step := projections.ITSMTicketRecorded{TicketID: d.TicketID, System: d.System, Step: store.ITSMStepNoted,
		Severity: claim.Severity, Mark: claim.Mark, AlertRef: claim.AlertRef}
	if read, err := n.conn.Read(ctx, d.ExternalID); err == nil {
		step.State = read.State
	}
	return n.ledger.RecordTicketStep(ctx, a.TenantID, step)
}

// failure keeps the receiver's address and answer text out of delivery records.
func (n *Notifier) failure(err error) error {
	var status *itsm.StatusError
	switch {
	case errors.As(err, &status):
		return notify.Settled(&notify.StatusRefusal{Channel: n.id, Status: status.Status})
	case notify.RedactedPolicyRefusal(err) != nil:
		return notify.RedactedPolicyRefusal(err)
	case errors.Is(err, itsm.ErrNoDoneTransition):
		return notify.Settled(errors.New("jira: the account has no transition that ends the issue"))
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s: no answer in time: %w", n.conn.System, context.DeadlineExceeded)
	}
	return errors.New(n.conn.System + ": request failed")
}

func hostOf(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

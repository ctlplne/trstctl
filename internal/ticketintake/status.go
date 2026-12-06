// SPDX-License-Identifier: BUSL-1.1

package ticketintake

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Change-request approval read (P13). The requests intake opened from a
// ServiceNow change_request wait on that change's approval: a relay reads the
// approval and state of exactly those tickets, by sys_id, and reports nothing
// else. The control plane decides the matching trstctl request once from what
// ServiceNow says — approved or rejected — and never from prose.

// MaxStatusTickets bounds one status read.
const MaxStatusTickets = 100

// StatusTable is the change request table, whose approval decides a request
// (P13).
const StatusTable = "change_request"

// StatusTables are the ServiceNow tables whose approval decides a request
// intake opened from them: change requests (P13), and catalog requested items
// and requests (P13-L2).
var StatusTables = map[string]bool{StatusTable: true, "sc_req_item": true, "sc_request": true}

// StatusTicketNoun is how a decision's reason names a ticket of table.
func StatusTicketNoun(table string) string {
	switch table {
	case "sc_req_item":
		return "requested item"
	case "sc_request":
		return "request"
	default:
		return "change"
	}
}

// ServiceNow approval values the control plane acts on.
const (
	ApprovalApproved = "approved"
	ApprovalRejected = "rejected"
)

var approvalPattern = regexp.MustCompile(`^[a-z_ ]{0,32}$`)
var statePattern = regexp.MustCompile(`^-?[0-9]{1,4}$|^$`)
var numberPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{0,40}$`)

// A person as ServiceNow names one: a user name or a mail address.
var personPattern = regexp.MustCompile(`^[^\x00-\x20\x7f]{1,254}$`)

// ApproverTable holds one row per approver of a ticket.
const ApproverTable = "sysapproval_approver"

// MaxTicketApprovers bounds the approvers kept for one ticket.
const MaxTicketApprovers = 20

// maxTicketRequesters bounds the people a ticket names as having asked for it:
// the opener and the requester.
const maxTicketRequesters = 2

// TicketPerson is one ServiceNow user, by the identifiers the read returns,
// lower-case. The same person is known by both, so a comparison that matches
// either one matches the person.
type TicketPerson struct {
	UserName string `json:"user_name,omitempty"`
	Email    string `json:"email,omitempty"`
}

// IDs are the identifiers the person is known by, the mail address first.
func (p TicketPerson) IDs() []string {
	var out []string
	for _, id := range []string{p.Email, p.UserName} {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

func (p TicketPerson) same(other TicketPerson) bool {
	for _, a := range p.IDs() {
		for _, b := range other.IDs() {
			if a == b {
				return true
			}
		}
	}
	return false
}

// requesterReference is the table's "who asked" reference beside opened_by.
func requesterReference(table string) string {
	if table == StatusTable {
		return "requested_by"
	}
	return "requested_for"
}

// StatusIntent is durable outbox data for one status read. TokenRef names the
// intake schedule's token, redeemed for one attempt.
type StatusIntent struct {
	Schedule       string   `json:"schedule,omitempty"`
	ConfigRevision string   `json:"config_revision,omitempty"`
	StatusID       string   `json:"status_id"`
	InstanceURL    string   `json:"instance_url"`
	TokenRef       string   `json:"token_ref"`
	SNTable        string   `json:"sn_table"`
	SourceRefs     []string `json:"source_refs"`
	// SubjectField and ProfileField are the schedule's mapped intake fields
	// (C0164). When set, the status read also fetches them, so the approval can
	// be bound to the content the request was opened with.
	SubjectField string `json:"subject_field,omitempty"`
	ProfileField string `json:"profile_field,omitempty"`
}

// TicketStatus is one ticket's approval and state as ServiceNow reports them.
type TicketStatus struct {
	SourceRef string `json:"source_ref"`
	Number    string `json:"number,omitempty"`
	Approval  string `json:"approval"`
	State     string `json:"state,omitempty"`
	// Subject and Profile are the ticket's CURRENT mapped fields, read with the
	// approval (C0164). They are empty only when the intent named no fields.
	Subject string `json:"subject,omitempty"`
	Profile string `json:"profile,omitempty"`
	// Approvers are the people whose approval rows ServiceNow holds as approved
	// for this ticket, and Requesters the people who opened it or asked for it
	// (C0480). An approval counts only from an approver who is none of the
	// requesters.
	Approvers  []TicketPerson `json:"approvers,omitempty"`
	Requesters []TicketPerson `json:"requesters,omitempty"`
}

// IndependentApprovers are the approvers who are not also a requester of the
// ticket, each as the identifiers that person is known by.
func (t TicketStatus) IndependentApprovers() [][]string {
	var out [][]string
	for _, approver := range t.Approvers {
		independent := len(approver.IDs()) != 0
		for _, requester := range t.Requesters {
			if approver.same(requester) {
				independent = false
			}
		}
		if independent {
			out = append(out, approver.IDs())
		}
	}
	return out
}

// MatchesIntake reports whether the ticket still carries the subject and profile
// the trstctl request was opened with. A caller that decides a request from a
// ticket approval must require it (C0164): an edited ticket never approves the
// snapshot taken at intake.
func (t TicketStatus) MatchesIntake(subject, profile string) bool {
	return t.Subject != "" && t.Profile != "" &&
		t.Subject == strings.TrimSpace(subject) && t.Profile == strings.TrimSpace(profile)
}

// StatusReport is what a relay returns for a status read.
type StatusReport struct {
	Schedule   string         `json:"schedule,omitempty"`
	StatusID   string         `json:"status_id"`
	ObservedAt time.Time      `json:"observed_at"`
	Tickets    []TicketStatus `json:"tickets"`
}

func validateStatusIntent(intent StatusIntent) error {
	if !ValidScheduleName(intent.Schedule) {
		return errors.New("ticket status: schedule must contain 1-40 lowercase letters, digits, underscores or hyphens")
	}
	if parsed, err := uuid.Parse(intent.StatusID); err != nil || parsed == uuid.Nil {
		return errors.New("ticket status: status_id must be a non-zero UUID")
	}
	if !StatusTables[intent.SNTable] {
		return errors.New("ticket status: only change_request, sc_req_item and sc_request approvals decide requests")
	}
	if !strings.HasPrefix(strings.TrimSpace(intent.TokenRef), "secret://") {
		return errors.New("ticket status: token_ref must be a secret:// reference")
	}
	if len(intent.SourceRefs) == 0 || len(intent.SourceRefs) > MaxStatusTickets {
		return fmt.Errorf("ticket status: a read names 1 to %d tickets", MaxStatusTickets)
	}
	for _, name := range []string{intent.SubjectField, intent.ProfileField} {
		if name != "" && !fieldPattern.MatchString(name) {
			return errors.New("ticket status: mapped field name is not bounded")
		}
	}
	if (intent.SubjectField == "") != (intent.ProfileField == "") {
		return errors.New("ticket status: subject and profile fields are named together")
	}
	seen := map[string]bool{}
	for _, ref := range intent.SourceRefs {
		if !ValidSourceRef(ref) || seen[ref] {
			return errors.New("ticket status: source refs must be distinct ServiceNow sys_ids")
		}
		seen[ref] = true
	}
	return nil
}

// StatusEndpoint is the one GET a status read makes: the approval and state of
// exactly the named change requests.
func StatusEndpoint(intent StatusIntent) (string, error) {
	if err := validateStatusIntent(intent); err != nil {
		return "", err
	}
	base, err := url.Parse(strings.TrimSpace(intent.InstanceURL))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", errors.New("ticket status: instance URL must be absolute")
	}
	if err := RequireHTTPS(base); err != nil {
		return "", err
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/now/table/" + intent.SNTable
	q := url.Values{}
	q.Set("sysparm_query", "sys_idIN"+strings.Join(intent.SourceRefs, ","))
	who := requesterReference(intent.SNTable)
	fields := "sys_id,number,approval,state,opened_by.user_name,opened_by.email," + who + ".user_name," + who + ".email"
	if intent.SubjectField != "" {
		// Same representation intake compared: display values, as field() reads.
		q.Set("sysparm_display_value", "all")
		fields += "," + intent.SubjectField + "," + intent.ProfileField
	}
	q.Set("sysparm_fields", fields)
	q.Set("sysparm_limit", strconv.Itoa(len(intent.SourceRefs)))
	q.Set("sysparm_exclude_reference_link", "true")
	base.RawQuery = q.Encode()
	base.Fragment = ""
	return base.String(), nil
}

// ParseStatusPage reads a status response: only the named tickets, once each.
func ParseStatusPage(r io.Reader, intent StatusIntent) ([]TicketStatus, error) {
	var payload struct {
		Result []map[string]json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(r).Decode(&payload); err != nil {
		return nil, fmt.Errorf("ticket status: parse ServiceNow response: %w", err)
	}
	out := make([]TicketStatus, 0, len(payload.Result))
	for _, raw := range payload.Result {
		out = append(out, TicketStatus{SourceRef: statusValue(raw, "sys_id"), Number: statusValue(raw, "number"),
			Approval: strings.ToLower(statusValue(raw, "approval")), State: statusValue(raw, "state"),
			Subject: field(raw, intent.SubjectField), Profile: field(raw, intent.ProfileField),
			Requesters: addPerson(addPerson(nil, person(raw, "opened_by")), person(raw, requesterReference(intent.SNTable)))})
	}
	if err := validateStatuses(intent, out); err != nil {
		return nil, err
	}
	return out, nil
}

// person reads the user a reference column names, by user name and mail
// address.
func person(row map[string]json.RawMessage, reference string) TicketPerson {
	return TicketPerson{UserName: strings.ToLower(statusValue(row, reference+".user_name")),
		Email: strings.ToLower(statusValue(row, reference+".email"))}
}

// addPerson keeps each person once; a person with no identifier is not kept.
func addPerson(list []TicketPerson, p TicketPerson) []TicketPerson {
	if len(p.IDs()) == 0 {
		return list
	}
	for _, have := range list {
		if have == p {
			return list
		}
	}
	return append(list, p)
}

// ApprovedRefs are the tickets of a status page that ServiceNow reports as
// approved: the ones whose approvers the relay reads next.
func ApprovedRefs(tickets []TicketStatus) []string {
	var out []string
	for _, t := range tickets {
		if t.Approval == ApprovalApproved {
			out = append(out, t.SourceRef)
		}
	}
	return out
}

// ApproverEndpoint is the second GET of a status read (C0480): the approved
// approval rows of exactly the tickets the first GET reported as approved.
func ApproverEndpoint(intent StatusIntent, refs []string) (string, error) {
	if err := validateStatusIntent(intent); err != nil {
		return "", err
	}
	asked := map[string]bool{}
	for _, ref := range intent.SourceRefs {
		asked[ref] = true
	}
	if len(refs) == 0 || len(refs) > len(intent.SourceRefs) {
		return "", errors.New("ticket status: an approver read names 1 or more of the asked tickets")
	}
	for _, ref := range refs {
		if !asked[ref] {
			return "", errors.New("ticket status: an approver read names a ticket that was not asked for")
		}
	}
	base, err := url.Parse(strings.TrimSpace(intent.InstanceURL))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", errors.New("ticket status: instance URL must be absolute")
	}
	if err := RequireHTTPS(base); err != nil {
		return "", err
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/now/table/" + ApproverTable
	q := url.Values{}
	q.Set("sysparm_query", "sysapprovalIN"+strings.Join(refs, ",")+"^state=approved")
	q.Set("sysparm_fields", "sysapproval,approver.user_name,approver.email")
	q.Set("sysparm_limit", strconv.Itoa(len(refs)*MaxTicketApprovers))
	q.Set("sysparm_exclude_reference_link", "true")
	base.RawQuery = q.Encode()
	base.Fragment = ""
	return base.String(), nil
}

// ParseApproverPage reads an approver response into the tickets it belongs to.
// A row for a ticket that was not reported as approved fails the read; approvers
// past MaxTicketApprovers for one ticket are dropped.
func ParseApproverPage(r io.Reader, intent StatusIntent, tickets []TicketStatus) ([]TicketStatus, error) {
	var payload struct {
		Result []map[string]json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(r).Decode(&payload); err != nil {
		return nil, fmt.Errorf("ticket status: parse ServiceNow approver response: %w", err)
	}
	out := append([]TicketStatus(nil), tickets...)
	index := map[string]int{}
	for i := range out {
		out[i].Approvers = nil
		if out[i].Approval == ApprovalApproved {
			index[out[i].SourceRef] = i
		}
	}
	if len(payload.Result) > len(index)*MaxTicketApprovers {
		return nil, errors.New("ticket status: the approver response holds more rows than were asked for")
	}
	for _, raw := range payload.Result {
		i, ok := index[statusValue(raw, "sysapproval")]
		if !ok {
			return nil, errors.New("ticket status: the approver response names a ticket that was not asked for")
		}
		if len(out[i].Approvers) < MaxTicketApprovers {
			out[i].Approvers = addPerson(out[i].Approvers, person(raw, "approver"))
		}
	}
	if err := validateStatuses(intent, out); err != nil {
		return nil, err
	}
	return out, nil
}

// statusValue reads the machine value of a status column: with display values
// requested ServiceNow wraps it as {display_value, value}, and the approval and
// state patterns match the value, not the label.
func statusValue(row map[string]json.RawMessage, name string) string {
	raw, ok := row[name]
	if !ok {
		return ""
	}
	var object struct {
		Value *string `json:"value"`
	}
	if json.Unmarshal(raw, &object) == nil && object.Value != nil {
		return strings.TrimSpace(*object.Value)
	}
	return field(row, name)
}

func validateStatuses(intent StatusIntent, tickets []TicketStatus) error {
	if len(tickets) > len(intent.SourceRefs) {
		return errors.New("ticket status: the response names more tickets than were asked for")
	}
	asked := map[string]bool{}
	for _, ref := range intent.SourceRefs {
		asked[ref] = true
	}
	seen := map[string]bool{}
	for _, t := range tickets {
		if !asked[t.SourceRef] || seen[t.SourceRef] {
			return errors.New("ticket status: the response names a ticket that was not asked for, or one twice")
		}
		seen[t.SourceRef] = true
		if !approvalPattern.MatchString(t.Approval) || !statePattern.MatchString(t.State) || !numberPattern.MatchString(t.Number) {
			return errors.New("ticket status: a ticket's approval, state or number is not a ServiceNow value")
		}
		if len(t.Subject) > 4096 || len(t.Profile) > 4096 {
			return errors.New("ticket status: a mapped field exceeds the 4096-byte bound")
		}
		if len(t.Approvers) > MaxTicketApprovers || len(t.Requesters) > maxTicketRequesters {
			return errors.New("ticket status: a ticket names more approvers or requesters than the bound")
		}
		if len(t.Approvers) != 0 && t.Approval != ApprovalApproved {
			return errors.New("ticket status: approvers are reported only for an approved ticket")
		}
		for _, p := range append(append([]TicketPerson(nil), t.Approvers...), t.Requesters...) {
			if len(p.IDs()) == 0 {
				return errors.New("ticket status: an approver or requester has no user name or mail address")
			}
			for _, id := range p.IDs() {
				if !personPattern.MatchString(id) || id != strings.ToLower(id) {
					return errors.New("ticket status: an approver or requester is not a lower-case user name or mail address")
				}
			}
		}
	}
	return nil
}

// ValidateStatusReport checks a relay's report against its durable intent.
func ValidateStatusReport(intent StatusIntent, report StatusReport) error {
	if err := validateStatusIntent(intent); err != nil {
		return err
	}
	if report.StatusID != intent.StatusID || ScheduleName(report.Schedule) != ScheduleName(intent.Schedule) || report.ObservedAt.IsZero() {
		return errors.New("ticket status: the report is for another read")
	}
	return validateStatuses(intent, report.Tickets)
}

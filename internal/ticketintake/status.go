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
	fields := "sys_id,number,approval,state"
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
			Subject: field(raw, intent.SubjectField), Profile: field(raw, intent.ProfileField)})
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

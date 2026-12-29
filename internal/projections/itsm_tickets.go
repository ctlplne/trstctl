// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventITSMTicketRecorded reports one step of a ticket in ServiceNow or Jira.
const EventITSMTicketRecorded = "itsm.ticket.recorded"

// ITSMTicketRecorded is its payload. The step that opened a ticket also says how the
// system was reached, so that the ticket can be closed long after the queue forgot the
// call; it holds references to credentials, never a credential.
type ITSMTicketRecorded struct {
	TicketID      string `json:"ticket_id"`
	System        string `json:"system"`
	Step          string `json:"step"`
	Done          bool   `json:"done,omitempty"`
	ChannelID     string `json:"channel_id,omitempty"`
	CaseKey       string `json:"case_key,omitempty"`
	Generation    int    `json:"generation,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
	IncidentID    string `json:"incident_id,omitempty"`
	Summary       string `json:"summary,omitempty"`
	Severity      string `json:"severity,omitempty"`
	Mark          int64  `json:"mark,omitempty"`
	AlertRef      string `json:"alert_ref,omitempty"`
	ExternalID    string `json:"external_id,omitempty"`
	Number        string `json:"number,omitempty"`
	State         string `json:"state,omitempty"`
	Reason        string `json:"reason,omitempty"`

	// How the system was reached. Source is "binding" (an operator's ServiceNow
	// binding), "response" (a response destination) or "channel".
	Source               string   `json:"source,omitempty"`
	URL                  string   `json:"url,omitempty"`
	Table                string   `json:"table,omitempty"`
	TokenRef             string   `json:"token_ref,omitempty"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
}

func init() {
	knownSchemaVersions[EventITSMTicketRecorded] = map[int]bool{1: true}
}

func (p *Projector) applyITSMTicketTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventITSMTicketRecorded {
		return false, nil
	}
	var d ITSMTicketRecorded
	if err := json.Unmarshal(e.Data, &d); err != nil {
		return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	return true, p.store.ApplyITSMTicketStepTx(ctx, tx, e.TenantID, store.ITSMTicketStep{Step: d.Step, Done: d.Done,
		ITSMTicket: store.ITSMTicket{ID: d.TicketID, System: d.System, ChannelID: d.ChannelID, CaseKey: d.CaseKey,
			Generation: d.Generation, CertificateID: d.CertificateID, IncidentID: d.IncidentID, Summary: d.Summary,
			Severity: d.Severity, Mark: d.Mark, AlertRef: d.AlertRef, ExternalID: d.ExternalID, Number: d.Number,
			State: d.State, Reason: d.Reason}}, e.Time, e.Sequence)
}

func addITSMTicketPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const (
		opaque = events.PrivacyFieldOpaqueExact
		text   = events.PrivacyFieldFreeTextClear
	)
	rules := []events.PrivacyFieldRule{privacyRule("/summary", text), privacyRule("/reason", text)}
	for _, path := range []string{"/ticket_id", "/system", "/step", "/done", "/channel_id", "/case_key", "/generation",
		"/certificate_id", "/incident_id", "/severity", "/mark", "/alert_ref", "/external_id", "/number", "/state",
		"/source", "/url", "/table", "/token_ref", "/allow_private_endpoint", "/private_egress_cidrs"} {
		rules = append(rules, privacyRule(path, opaque))
	}
	policies[privacyEventPolicyKey{EventITSMTicketRecorded, 1}] = privacyRules(rules...)
}

func addITSMTicketPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventITSMTicketRecorded, 1}] = privacyPayloadShape[ITSMTicketRecorded]()
}

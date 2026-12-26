// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/itsm"
	"trstctl.com/trstctl/internal/notify/ticket"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func (d *issuanceDispatcher) handleServiceNowTicket(ctx context.Context, m orchestrator.Message) error {
	var p orchestrator.ServiceNowTicketRequest
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: decode ServiceNow ticket payload: %w", err))
	}
	table, ok := orchestrator.NormalizeServiceNowTable(p.Table)
	if !ok {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: unsupported ServiceNow table %q", p.Table))
	}
	binding, err := d.currentServiceNowBinding(m.TenantID, p.InstanceURL, p.TokenRef, p.AllowPrivateEndpoint)
	if err != nil {
		return orchestrator.DefiniteNoEffect(err)
	}
	endpoint, err := serviceNowTableEndpoint(binding.InstanceURL, table)
	if err != nil {
		return orchestrator.DefiniteNoEffect(err)
	}
	client, err := cloudHTTPClient(endpoint, binding.AllowPrivateEndpoint, binding.PrivateEgressCIDRs)
	if err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: ServiceNow endpoint rejected: %w", err))
	}
	token, err := resolveOperatorCredentialRef(ctx, binding.TokenRef)
	if err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: resolve ServiceNow token ref: %w", err))
	}
	tokenBytes := []byte(token)
	defer secret.Wipe(tokenBytes)

	conn := itsm.Conn{System: itsm.ServiceNow, BaseURL: binding.InstanceURL, Table: table, Credential: tokenBytes,
		Client: client, IdempotencyKey: m.IdempotencyKey}
	if p.CorrelationID != "" {
		conn.Header = map[string]string{"X-Trstctl-Correlation-ID": p.CorrelationID}
	}
	return d.openTicket(ctx, m, conn, itsm.Ticket{Summary: p.ShortDescription, Description: p.Description,
		Category: p.Category, Urgency: p.Urgency, Impact: p.Impact, Correlation: p.CorrelationID,
		Extra: map[string]string{"u_trstctl_ticket": p.ID, "u_trstctl_tenant": m.TenantID}},
		projections.ITSMTicketRecorded{TicketID: p.ID, System: itsm.ServiceNow, CertificateID: p.CertificateID,
			IncidentID: p.IncidentID, Summary: p.ShortDescription, Source: ticketSourceBinding, URL: binding.InstanceURL,
			Table: table, TokenRef: binding.TokenRef, AllowPrivateEndpoint: binding.AllowPrivateEndpoint})
}

// openTicket creates one ticket and records what the system returned. From the create
// on, an error cannot prove that nothing was made, so a later attempt looks for the
// ticket before it creates one.
func (d *issuanceDispatcher) openTicket(ctx context.Context, m orchestrator.Message, conn itsm.Conn, t itsm.Ticket, step projections.ITSMTicketRecorded) error {
	if _, recorded, err := d.orch.OpenedTicket(ctx, m.TenantID, step.TicketID); err != nil || recorded {
		return err
	}
	marker := itsm.Marker(m.TenantID, step.TicketID)
	var rec itsm.Record
	found := false
	if m.Attempts > 1 {
		var err error
		if rec, found, err = conn.Find(ctx, marker); err != nil {
			return ticketRetry(err)
		}
		row, known, err := d.store.GetITSMTicket(ctx, m.TenantID, step.TicketID)
		if err != nil {
			return err
		}
		if !found && conn.System == itsm.Jira && known && time.Since(row.UpdatedAt) < ticket.JiraSearchLag {
			return orchestrator.DeferDeliveryUntil(errors.New("server: Jira may not list an earlier create yet"),
				row.UpdatedAt.Add(ticket.JiraSearchLag))
		}
	}
	if !found {
		if conn.System == itsm.Jira {
			begin := step
			begin.Step, begin.Source, begin.URL, begin.TokenRef = store.ITSMStepOpening, "", "", ""
			if err := d.orch.RecordTicketStep(ctx, m.TenantID, begin); err != nil {
				return err
			}
		}
		var err error
		if rec, err = conn.Open(ctx, marker, t); err != nil {
			return ticketRetry(err)
		}
	}
	if conn.System == itsm.Jira && rec.ID != "" {
		// Jira's answer to a create names the issue but not its status.
		if read, err := conn.Read(ctx, rec.ID); err == nil {
			if rec.Number == "" {
				rec.Number = read.Number
			}
			rec.State = read.State
		}
	}
	step.Step, step.ExternalID, step.Number, step.State = store.ITSMStepOpened, rec.ID, rec.Number, rec.State
	return d.orch.RecordTicketStep(ctx, m.TenantID, step)
}

// maxTicketRetryAfter bounds how long a ticket system may ask a delivery to wait.
const maxTicketRetryAfter = 15 * time.Minute

// ticketRetry waits as long as a rate-limiting answer asks. A 429 made nothing, so
// the wait costs no attempt.
func ticketRetry(err error) error {
	var status *itsm.StatusError
	if errors.As(err, &status) && status.Status == http.StatusTooManyRequests && status.RetryAfter > 0 {
		return orchestrator.DeferDeliveryUntil(fmt.Errorf("server: %w", err), time.Now().Add(min(status.RetryAfter, maxTicketRetryAfter)))
	}
	return fmt.Errorf("server: %w", err)
}

// failTicketTerminal records on the ticket that the queue gave up on it, in words
// that hold no address and no answer text.
func (d *issuanceDispatcher) failTicketTerminal(ctx context.Context, m orchestrator.Message, ticketID, system string, cause error) error {
	if ticketID == "" {
		return nil
	}
	reason := "No answer from the ticket system. Check there whether the change arrived."
	var status *itsm.StatusError
	if errors.As(cause, &status) {
		reason = fmt.Sprintf("The ticket system refused the request (HTTP %d).", status.Status)
	}
	return d.orch.RecordTicketStep(ctx, m.TenantID, projections.ITSMTicketRecorded{TicketID: ticketID, System: system,
		Step: store.ITSMStepFailed, Reason: reason})
}

// currentServiceNowBinding re-matches a queued ServiceNow ticket or incident
// closure against the operator's ServiceNow bindings as they are now (CR-008).
// The row was matched when it was queued, but a binding the operator has since
// withdrawn, made relay-only or made private no longer serves it, and a private
// row reaches only the CIDRs its binding grants now.
func (d *issuanceDispatcher) currentServiceNowBinding(tenantID, instanceURL, tokenRef string, allowPrivateEndpoint bool) (api.ServiceNowBinding, error) {
	binding, err := api.MatchServiceNowBinding(d.serviceNowBindings, tenantID, instanceURL, tokenRef, allowPrivateEndpoint)
	if err != nil {
		return api.ServiceNowBinding{}, fmt.Errorf("server: the ServiceNow destination this row was queued for no longer matches an operator-approved binding: %w", err)
	}
	return binding, nil
}

func serviceNowTableEndpoint(instanceURL, table string) (string, error) {
	base, err := url.Parse(strings.TrimSpace(instanceURL))
	if err != nil {
		return "", fmt.Errorf("server: parse ServiceNow instance URL: %w", err)
	}
	if base.Scheme == "" || base.Host == "" {
		return "", fmt.Errorf("server: ServiceNow instance URL must be absolute")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/now/table/" + table
	base.RawQuery = ""
	base.Fragment = ""
	return base.String(), nil
}

// The ways a recorded ticket's system is reached.
const (
	ticketSourceBinding  = "binding"
	ticketSourceResponse = "response"
)

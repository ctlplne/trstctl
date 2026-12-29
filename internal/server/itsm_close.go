// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/itsm"
	"trstctl.com/trstctl/internal/notify/ticket"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboundcred"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// serviceNowResolved is ServiceNow's incident state Resolved; Closed is 7.
const serviceNowResolved = itsm.ServiceNowResolved

// Why a ticket is left for a person to close in the ticket system.
const (
	ticketCloseThereNoRecord  = "trstctl cannot tell which record is this ticket. Close it in the ticket system."
	ticketCloseThereNoPath    = "Jira offers no transition that ends this issue now. Close it in Jira, or name the transition."
	ticketCloseThereGone      = "The ticket system no longer shows this record. Check it there."
	ticketCloseThereElsewhere = "The channel now points at another system. Close this ticket in the system it was opened in."
	legacyTicketWindowBefore  = 5 * time.Minute
	legacyTicketWindowAfter   = 24 * time.Hour
)

var errTicketMovedChannel = errors.New("server: the channel now points at another system")

// handleServiceNowClose closes, or reads, a ticket that trstctl opened, and resolves
// the ServiceNow incidents of a closed trstctl incident (P13). It writes only to the
// record whose ID the system returned, and leaves a ticket that has ended alone, so a
// replayed delivery changes nothing. The bindings' credential is resolved only here.
func (d *issuanceDispatcher) handleServiceNowClose(ctx context.Context, m orchestrator.Message) error {
	var p orchestrator.ServiceNowCloseRequest
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: decode ticket close payload: %w", err))
	}
	// binding connects to an operator's ServiceNow binding as it is configured now.
	binding := func(instanceURL, tableName, tokenRef string, allowPrivate bool) (itsm.Conn, func(), error) {
		table, ok := orchestrator.NormalizeServiceNowTable(tableName)
		if !ok {
			return itsm.Conn{}, nil, orchestrator.DefiniteNoEffect(fmt.Errorf("server: unsupported ServiceNow table %q", tableName))
		}
		bound, err := d.currentServiceNowBinding(m.TenantID, instanceURL, tokenRef, allowPrivate)
		if err != nil {
			return itsm.Conn{}, nil, orchestrator.DefiniteNoEffect(err)
		}
		client, err := cloudHTTPClient(bound.InstanceURL, bound.AllowPrivateEndpoint, bound.PrivateEgressCIDRs)
		if err != nil {
			return itsm.Conn{}, nil, orchestrator.DefiniteNoEffect(fmt.Errorf("server: ServiceNow endpoint rejected: %w", err))
		}
		token, err := resolveOperatorCredentialRef(ctx, bound.TokenRef)
		if err != nil {
			return itsm.Conn{}, nil, orchestrator.DefiniteNoEffect(fmt.Errorf("server: resolve ServiceNow token ref: %w", err))
		}
		tokenBytes := []byte(token)
		return itsm.Conn{System: itsm.ServiceNow, BaseURL: bound.InstanceURL, Table: table, Credential: tokenBytes,
			Client: client, IdempotencyKey: m.IdempotencyKey}, func() { secret.Wipe(tokenBytes) }, nil
	}
	recorded := func(opened projections.ITSMTicketRecorded) (itsm.Conn, func(), error) {
		if opened.Source == ticketSourceBinding {
			return binding(opened.URL, opened.Table, opened.TokenRef, opened.AllowPrivateEndpoint)
		}
		return d.recordedTicketConn(ctx, m, opened)
	}
	switch {
	case m.Destination == orchestrator.DestinationITSMTicketRead:
		return d.readTicket(ctx, m.TenantID, p.TicketID, recorded)
	case p.IncidentID != "":
		return d.closeIncidentTickets(ctx, m.TenantID, p, binding, recorded)
	case p.TicketID == "" || p.CloseNotes == "":
		return orchestrator.DefiniteNoEffect(errors.New("server: the close names no ticket or no notes"))
	}
	row, known, err := d.store.GetITSMTicket(ctx, m.TenantID, p.TicketID)
	if err != nil {
		return err
	}
	opened, returned, err := d.orch.OpenedTicket(ctx, m.TenantID, p.TicketID)
	if err != nil {
		return err
	}
	kept, err := d.orch.TicketKept(ctx, m.TenantID, p.TicketID)
	if err != nil {
		return err
	}
	switch {
	case returned && opened.ExternalID != "":
		return d.closeRecordedTicket(ctx, m.TenantID, p, opened, recorded)
	case known && row.Status == store.ITSMTicketFailed:
		return nil // it was never opened
	case !returned && (kept || row.ChannelID != ""):
		return errors.New("server: the ticket is not open yet")
	case !returned && p.System == "" && p.CorrelationID != "":
		conn, release, err := binding(p.InstanceURL, p.Table, p.TokenRef, p.AllowPrivateEndpoint)
		if err != nil {
			return err
		}
		defer release()
		return d.closeUnrecordedTicket(ctx, m.TenantID, p, conn)
	default:
		return d.leaveTicket(ctx, m.TenantID, p.TicketID, row.System, ticketCloseThereNoRecord)
	}
}

type ticketConnector func(projections.ITSMTicketRecorded) (itsm.Conn, func(), error)

// recordedTicketConn reaches the system of a ticket that a response destination or a
// notification channel opened, as they are configured now.
func (d *issuanceDispatcher) recordedTicketConn(ctx context.Context, m orchestrator.Message, opened projections.ITSMTicketRecorded) (itsm.Conn, func(), error) {
	if opened.Source == ticketSourceResponse {
		client, err := tenantCloudHTTPClient(opened.URL, opened.AllowPrivateEndpoint, opened.PrivateEgressCIDRs, d.tenantPrivateEgressCeiling)
		if err != nil {
			return itsm.Conn{}, nil, orchestrator.DefiniteNoEffect(fmt.Errorf("server: Jira endpoint rejected: %w", err))
		}
		token, err := resolveBoundCredentialRef(d.outboundCredentialScope(ctx, m.TenantID, outboundcred.IntegrationResponseIntegration), opened.TokenRef, client)
		if err != nil {
			return itsm.Conn{}, nil, orchestrator.DefiniteNoEffect(fmt.Errorf("server: resolve Jira token ref: %w", err))
		}
		tokenBytes := []byte(token)
		return itsm.Conn{System: itsm.Jira, BaseURL: opened.URL, Credential: tokenBytes, Client: client,
			IdempotencyKey: m.IdempotencyKey}, func() { secret.Wipe(tokenBytes) }, nil
	}
	if d.ticketChannels == nil {
		return itsm.Conn{}, nil, orchestrator.DefiniteNoEffect(errors.New("server: ticket channels are not available"))
	}
	selection, err := d.ticketChannels.ResolveNotificationChannels(ctx, m.TenantID, []string{opened.ChannelID})
	if err != nil {
		return itsm.Conn{}, nil, err
	}
	for _, ch := range selection.Channels {
		if channel, ok := ch.(*ticket.Notifier); ok {
			conn := channel.Conn()
			if at, err := url.Parse(conn.BaseURL); err != nil || at.Scheme+"://"+at.Host != opened.URL || conn.System != opened.System {
				channel.Release()
				return itsm.Conn{}, nil, errTicketMovedChannel
			}
			conn.IdempotencyKey = m.IdempotencyKey
			return conn, channel.Release, nil
		}
	}
	return itsm.Conn{}, nil, orchestrator.DefiniteNoEffect(fmt.Errorf("server: the %s channel is no longer configured", opened.ChannelID))
}

func (d *issuanceDispatcher) leaveTicket(ctx context.Context, tenantID, ticketID, system, reason string) error {
	if system == "" {
		system = itsm.ServiceNow
	}
	return d.orch.RecordTicketStep(ctx, tenantID, projections.ITSMTicketRecorded{TicketID: ticketID, System: system,
		Step: store.ITSMStepFailed, Reason: reason})
}

func (d *issuanceDispatcher) closeRecordedTicket(ctx context.Context, tenantID string, p orchestrator.ServiceNowCloseRequest, opened projections.ITSMTicketRecorded, connect ticketConnector) error {
	conn, release, err := connect(opened)
	if errors.Is(err, errTicketMovedChannel) {
		return d.leaveTicket(ctx, tenantID, p.TicketID, opened.System, ticketCloseThereElsewhere)
	}
	if err != nil {
		return err
	}
	defer release()
	rec, err := conn.Close(ctx, opened.ExternalID, p.CloseNotes, p.Transition)
	var status *itsm.StatusError
	switch {
	case errors.Is(err, itsm.ErrNoDoneTransition):
		return d.leaveTicket(ctx, tenantID, p.TicketID, opened.System, ticketCloseThereNoPath)
	case errors.As(err, &status) && status.Status == http.StatusNotFound:
		return d.leaveTicket(ctx, tenantID, p.TicketID, opened.System, ticketCloseThereGone)
	case err != nil:
		return ticketRetry(err)
	}
	return d.orch.RecordTicketStep(ctx, tenantID, projections.ITSMTicketRecorded{TicketID: p.TicketID, System: opened.System,
		Step: store.ITSMStepClosed, State: rec.State})
}

// closeUnrecordedTicket closes a ticket whose record ID nobody kept: the one record
// with exactly its correlation ID that was created when it was asked for.
func (d *issuanceDispatcher) closeUnrecordedTicket(ctx context.Context, tenantID string, p orchestrator.ServiceNowCloseRequest, conn itsm.Conn) error {
	leave := func() error {
		return d.leaveTicket(ctx, tenantID, p.TicketID, itsm.ServiceNow, ticketCloseThereNoRecord)
	}
	asked, found, err := d.orch.TicketRequestedAt(ctx, tenantID, p.TicketID)
	if err != nil {
		return err
	}
	if !found || !itsm.SafeQueryValue(p.CorrelationID) {
		return leave()
	}
	records, err := conn.FindByCorrelation(ctx, p.CorrelationID)
	if err != nil {
		return ticketRetry(err)
	}
	var matches []itsm.Record
	for _, rec := range records {
		if !rec.CreatedAt.Before(asked.Add(-legacyTicketWindowBefore)) && !rec.CreatedAt.After(asked.Add(legacyTicketWindowAfter)) {
			matches = append(matches, rec)
		}
	}
	// A full page may hide a second match.
	if len(matches) != 1 || len(records) >= 20 || !itsm.ValidID(matches[0].ID) {
		return leave()
	}
	rec, err := conn.Close(ctx, matches[0].ID, p.CloseNotes, "")
	if err != nil {
		return ticketRetry(err)
	}
	return d.orch.RecordTicketStep(ctx, tenantID, projections.ITSMTicketRecorded{TicketID: p.TicketID, System: itsm.ServiceNow,
		Step: store.ITSMStepClosed, Number: rec.Number, State: rec.State})
}

// closeIncidentTickets resolves the ServiceNow incidents that the incident's response
// dispatch opened at the named instance.
func (d *issuanceDispatcher) closeIncidentTickets(ctx context.Context, tenantID string, p orchestrator.ServiceNowCloseRequest,
	binding func(string, string, string, bool) (itsm.Conn, func(), error), recorded ticketConnector) error {
	if p.CorrelationID != orchestrator.IncidentCorrelationID(p.IncidentID) || p.CloseNotes == "" {
		return orchestrator.DefiniteNoEffect(errors.New("server: the ServiceNow close names no incident correlation"))
	}
	rows, err := d.store.ListITSMTickets(ctx, tenantID, "", p.IncidentID, 100)
	if err != nil {
		return err
	}
	kept, closed := 0, 0
	for _, row := range rows {
		if row.System != itsm.ServiceNow || row.Status == store.ITSMTicketFailed {
			continue
		}
		kept++
		opened, returned, err := d.orch.OpenedTicket(ctx, tenantID, row.ID)
		if err != nil {
			return err
		}
		switch {
		case !returned:
			return errors.New("server: a ServiceNow ticket of this incident is not open yet")
		case opened.URL != p.InstanceURL || opened.ExternalID == "":
			continue
		}
		one := p
		one.TicketID = row.ID
		if err := d.closeRecordedTicket(ctx, tenantID, one, opened, recorded); err != nil {
			return err
		}
		closed++
	}
	switch {
	case closed > 0:
		return nil
	case kept > 0:
		return errors.New("server: no ticket of this incident is a record at the named ServiceNow instance; close it in ServiceNow")
	}
	// The incident's tickets are older than their records: close only an answer of one.
	conn, release, err := binding(p.InstanceURL, p.Table, p.TokenRef, p.AllowPrivateEndpoint)
	if err != nil {
		return err
	}
	defer release()
	records, err := conn.FindByCorrelation(ctx, p.CorrelationID)
	switch {
	case err != nil:
		return ticketRetry(err)
	case len(records) == 0:
		return fmt.Errorf("server: no ServiceNow %s carries correlation %s yet", conn.Table, p.CorrelationID)
	case len(records) > 1 || !itsm.ValidID(records[0].ID):
		return errors.New("server: several ServiceNow records carry this incident's correlation ID; close them in ServiceNow")
	}
	if _, err := conn.Close(ctx, records[0].ID, p.CloseNotes, ""); err != nil {
		return ticketRetry(err)
	}
	return nil
}

// readTicket records the state of an open ticket when it changed.
func (d *issuanceDispatcher) readTicket(ctx context.Context, tenantID, ticketID string, connect ticketConnector) error {
	row, found, err := d.store.GetITSMTicket(ctx, tenantID, ticketID)
	if err != nil || !found || row.Status != store.ITSMTicketOpen {
		return err
	}
	opened, returned, err := d.orch.OpenedTicket(ctx, tenantID, ticketID)
	if err != nil || !returned || opened.ExternalID == "" {
		return err
	}
	conn, release, err := connect(opened)
	if errors.Is(err, errTicketMovedChannel) {
		return nil
	}
	if err != nil {
		return err
	}
	defer release()
	rec, err := conn.Read(ctx, opened.ExternalID)
	if err != nil {
		return ticketRetry(err)
	}
	// An unchanged answer records nothing: the history grows with changes, not with time.
	if rec.State == row.State && !rec.Done {
		return nil
	}
	return d.orch.RecordTicketStep(ctx, tenantID, projections.ITSMTicketRecorded{TicketID: ticketID, System: opened.System,
		Step: store.ITSMStepRead, State: rec.State, Done: rec.Done})
}

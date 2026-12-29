// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ticketApproverIsIndependent holds one ticket approver, under every identifier
// that person is known by, to the requester-is-not-approver rule.
func (o *Orchestrator) ticketApproverIsIndependent(ctx context.Context, tenantID, requester string, ids []string) (bool, error) {
	if len(ids) == 0 {
		return false, nil
	}
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			return false, nil
		}
		err := issuancerequest.CanDecide(requester, id)
		if err == nil {
			err = o.requesterIsNotDecider(ctx, tenantID, requester, id)
		}
		if errors.Is(err, issuancerequest.ErrRequesterCannotDecide) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
	return true, nil
}

// TicketDecisionEventID is the one decision event a ticket's approval records
// for the request intake opened from it.
func TicketDecisionEventID(tenantID, requestID string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("issuance-request-ticket-decision\x00"+tenantID+"\x00"+requestID)).String()
}

// DecideIssuanceRequestFromTicket records the decision a ServiceNow change
// request's approval made for the request intake opened from it (P13): the
// same lifecycle and separation of duties as a reviewer's decision, under an
// event id derived from the request, so reading the same approval again — or
// a second relay racing the first — records it once. It reports whether this
// call recorded the decision.
//
// approvers are the people ServiceNow holds as having approved the ticket,
// each as the identifiers that person is known by (the first one is recorded),
// already without the ticket's own opener and requester (C0480). An approval
// needs at least one, and each is held to the requester-is-not-approver rule
// against the request's requester: an approver who fails it is not counted, and
// with none left the request stays waiting. The ones counted are recorded in
// the decision beside the ticket. A denial needs no approver.
func (o *Orchestrator) DecideIssuanceRequestFromTicket(ctx context.Context, tenantID, requestID, to, decidedBy, reason string, approvers [][]string) (bool, error) {
	if to != issuancerequest.StateApproved && to != issuancerequest.StateDenied {
		return false, fmt.Errorf("orchestrator: a ticket approval approves or denies, not %q", to)
	}
	current, err := o.store.GetIssuanceRequest(ctx, tenantID, requestID)
	if err != nil {
		return false, err
	}
	if current.Status != issuancerequest.StateRequested {
		return false, nil
	}
	if _, err := issuancerequest.Transition(current.Status, to); err != nil {
		return false, err
	}
	if err := issuancerequest.CanDecide(current.Requester, decidedBy); err != nil {
		return false, err
	}
	if err := o.requesterIsNotDecider(ctx, tenantID, current.Requester, decidedBy); err != nil {
		return false, err
	}
	if to == issuancerequest.StateApproved {
		var independent []string
		for _, approver := range approvers {
			ok, err := o.ticketApproverIsIndependent(ctx, tenantID, current.Requester, approver)
			if err != nil {
				return false, err
			}
			if ok {
				independent = append(independent, approver[0])
			}
		}
		if len(independent) == 0 {
			return false, fmt.Errorf("%w: the ticket names no approver other than the requester %q; "+
				"someone else must approve it, in ServiceNow or here", issuancerequest.ErrRequesterCannotDecide, current.Requester)
		}
		decidedBy += " (approved by " + strings.Join(independent, ", ") + ")"
	}
	payload, err := json.Marshal(projections.IssuanceRequestDecided{ID: requestID, Status: to, DecidedBy: decidedBy,
		Reason: reason, DecidedAt: time.Now().UTC(), Names: o.issuanceRequestNames(current)})
	if err != nil {
		return false, err
	}
	id := TicketDecisionEventID(tenantID, requestID)
	ev, err := o.emitPrepared(ctx, events.Event{ID: id, Type: projections.EventIssuanceRequestDecided, TenantID: tenantID, Data: payload})
	if err != nil {
		return false, err
	}
	if ev.ID != id || ev.Type != projections.EventIssuanceRequestDecided {
		return false, fmt.Errorf("%w: ticket decision changed", store.ErrIdempotencyConflict)
	}
	return true, nil
}

// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/api"
)

const operatorLeaveSource = "provider:leave"

type providerLeaveRequest struct {
	Reason string `json:"reason"`
}

type leftCustomer struct {
	CustomerID    string   `json:"customer_id"`
	CustomerName  string   `json:"customer_name"`
	GrantsRevoked []string `json:"grants_revoked"`
	api.ProviderLeft
}

type providerLeaveResult struct {
	OperatorID string         `json:"operator_id"`
	Customers  []leftCustomer `json:"customers"`
}

// leave closes every way in for one operator, over all customers: the directory account that
// every sign-in and open provider session checks, the grants, the open work sessions and the
// host tokens that act as the person. Running it again finishes what an earlier run did not.
func (s *Service) leave(ctx context.Context, actor Operator, operatorID, reason string) (providerLeaveResult, error) {
	result := providerLeaveResult{Customers: []leftCustomer{}}
	if err := s.requirePermission(ctx, actor, PermOperatorsAdmin); err != nil {
		return result, err
	}
	operatorID, reason = strings.TrimSpace(operatorID), strings.TrimSpace(reason)
	if operatorID == "" || reason == "" {
		return result, operatorInput(errors.New("provider: name the operator and give a reason"))
	}
	if s.access == nil || s.mutations == nil || s.work == nil || s.delegations == nil {
		return result, errors.New("provider: the leaver action is not configured")
	}
	identity, err := s.access.ResolveOperator(ctx, operatorID)
	if errors.Is(err, ErrNotFound) {
		identity = OperatorIdentity{ID: operatorID, ExternalID: operatorID, UserName: operatorID, CreatedAt: s.clock().UTC()}
	} else if err != nil {
		return result, err
	}
	if identity.ID == actor.ID || identity.ExternalID == actor.ID {
		return result, fmt.Errorf("%w: another administrator ends your own access", ErrForbidden)
	}
	result.OperatorID = identity.ID
	// The grants are read before the account goes, because ending the account ends them.
	set, err := s.delegations.Delegations(ctx)
	if err != nil {
		return result, err
	}
	// The account goes first: from this event on the person cannot sign in and their open
	// sessions stop, also if a later step has to be run again.
	now := s.clock().UTC()
	identity.Active, identity.Role = false, ""
	identity.Source, identity.UpdatedAt, identity.DeprovisionedAt = operatorLeaveSource, now, now
	if _, err := s.emit(ctx, EventOperatorOffboarded, providerAuthorityTenant, AuthorityEvent{Operator: &identity, EffectiveAt: now,
		Audit: AuditEvent{Type: EventOperatorOffboarded, OperatorID: actor.ID, OperatorEmail: actor.Email, Subject: identity.ID, Reason: reason, At: now}}); err != nil {
		return result, err
	}
	customers, err := s.store.ListTenants(ctx)
	if err != nil {
		return result, err
	}
	leaver := api.ProviderLeaver{OperatorID: identity.ID, By: firstNonEmptyString(actor.Email, actor.ID),
		Names: []api.ProviderName{{Kind: "directory ID", Value: identity.ID}, {Kind: "identity provider subject", Value: identity.ExternalID},
			{Kind: "user name", Value: identity.UserName}, {Kind: api.ProviderMailName, Value: identity.Email}}}
	keys := slices.Compact([]string{identity.ID, identity.ExternalID})
	for _, customer := range customers {
		if customer.Status == TenantOffboarded {
			continue
		}
		left := leftCustomer{CustomerID: customer.ID, CustomerName: customer.Name, GrantsRevoked: []string{}}
		var revoked []DelegationMutation
		for _, key := range keys {
			for _, operation := range set.byOperator[key][customer.ID] {
				revoked = append(revoked, DelegationMutation{OperatorID: key, CustomerID: customer.ID, Operation: operation, Source: providerHTTPDelegationSource})
				left.GrantsRevoked = append(left.GrantsRevoked, string(operation))
			}
		}
		if len(revoked) > 0 {
			if _, err := s.emit(ctx, EventDelegationRevoked, customer.ID, AuthorityEvent{Delegations: revoked, EffectiveAt: now,
				Audit: AuditEvent{Type: EventDelegationRevoked, TenantID: customer.ID, OperatorID: actor.ID, OperatorEmail: actor.Email,
					Subject: identity.ID, Reason: "the operator left: " + reason, At: now}}); err != nil {
				return result, err
			}
		}
		if left.ProviderLeft, err = s.work.EndProviderOperator(ctx, customer.ID, leaver); err != nil {
			return result, fmt.Errorf("provider: end the operator's access in %s; run the action again: %w", customer.Name, err)
		}
		result.Customers = append(result.Customers, left)
	}
	return result, nil
}

func (h *handler) operatorLeave(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	var body providerLeaveRequest
	if err := decodeProviderBody(r, &body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	result, err := h.svc.leave(r.Context(), op, providerOperatorPathID(r.URL.Path, "/leave"), body.Reason)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

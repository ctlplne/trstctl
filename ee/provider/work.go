// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/api"
	corestore "trstctl.com/trstctl/internal/store"
)

// AuditProviderWorkOpened is recorded in the customer's history and in the provider's when an
// operator opens a work session.
const AuditProviderWorkOpened = "provider.work_session_opened"

type providerWorkRequest struct {
	Role    string `json:"role"`
	Reason  string `json:"reason"`
	Minutes int    `json:"minutes,omitempty"`
}

// openWork opens a limited work session in one delegated customer. The customer's own list of
// roles decides which role it may carry.
func (s *Service) openWork(ctx context.Context, actor Operator, tenantID string, req providerWorkRequest) (corestore.ProviderWork, error) {
	if s.work == nil {
		return corestore.ProviderWork{}, ErrNotFound
	}
	if err := s.authorize(ctx, actor, tenantID, OpWork, ClassNone); err != nil {
		return corestore.ProviderWork{}, err
	}
	name := strings.TrimSpace(actor.Email)
	if name == "" {
		name = actor.ID
	}
	work, err := s.work.OpenProviderWork(ctx, tenantID, api.ProviderWorkRequest{
		OperatorID: actor.ID, Operator: name, Role: req.Role, Reason: req.Reason, Minutes: req.Minutes,
	})
	if err != nil {
		return corestore.ProviderWork{}, providerWorkError(err)
	}
	if !s.recordCustomerEvent(ctx, AuditProviderWorkOpened, tenantID, actor, work.ID, "role="+work.Role, false) {
		return corestore.ProviderWork{}, fmt.Errorf("%w: the work session could not be recorded in the provider's history", ErrForbidden)
	}
	return work, nil
}

func providerWorkError(err error) error {
	switch {
	case errors.Is(err, api.ErrProviderWorkRefused), errors.Is(err, api.ErrProviderWorkClosed):
		return fmt.Errorf("%w: %s", ErrForbidden, err.Error())
	case errors.Is(err, api.ErrProviderWorkInvalid):
		return operatorInput(err)
	}
	return err
}

func (h *handler) openWorkSession(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	tenantID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/work-sessions")
	var body providerWorkRequest
	if err := decodeProviderBody(r, &body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	work, err := h.svc.openWork(r.Context(), op, tenantID, body)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, work)
}

// enterWorkSession signs the operator's own browser into the customer's console. It is not
// replayed from a stored receipt: each call makes a new browser session for an open work session.
func (h *handler) enterWorkSession(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorForMutation(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	if op.Session != "" && !validProviderSessionCSRF(r) {
		writeProviderError(w, ErrForbidden)
		return
	}
	tenantID, workID, found := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/enter"), "/work-sessions/")
	if !found || h.svc.work == nil {
		writeProviderError(w, ErrNotFound)
		return
	}
	if err := h.svc.authorize(r.Context(), op, tenantID, OpWork, ClassNone); err != nil {
		writeProviderError(w, err)
		return
	}
	if err := h.svc.work.EnterProviderWork(w, r, tenantID, op.ID, workID); err != nil {
		writeProviderError(w, providerWorkError(err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// WorkGate says whether an operator may still be in a customer's workspace: they hold the work
// grant and, when a directory is connected, their account there is active.
func WorkGate(delegations DelegationSource, directory OperatorDirectory) api.ProviderWorkGate {
	return func(ctx context.Context, operatorID, customerID string) (bool, error) {
		if delegations == nil {
			return false, nil
		}
		set, err := delegations.Delegations(ctx)
		if err != nil {
			return false, err
		}
		if set.Authorize(Operator{ID: operatorID}, customerID, OpWork) != nil {
			return false, nil
		}
		if directory == nil {
			return true, nil
		}
		identity, err := directory.ResolveOperator(ctx, operatorID)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return err == nil && identity.Active, err
	}
}

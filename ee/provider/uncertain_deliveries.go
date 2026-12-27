// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/uncertain"
)

// UncertainDeliveryAdmin lists a customer's uncertain deliveries and takes a
// release request through core's governed operation. The customer's own
// approval rule still decides the release: the provider only asks.
type UncertainDeliveryAdmin interface {
	List(ctx context.Context, tenantID, caller, cursor string, limit int) (uncertain.Page, error)
	Release(ctx context.Context, tenantID, requester, ref string, in uncertain.ReleaseInput) (uncertain.ReleaseResult, error)
}

// ErrUncertainDeliveriesUnavailable means core's release service is not attached.
var ErrUncertainDeliveriesUnavailable = errors.New("provider: uncertain-delivery release is not available on this deployment")

// ListTenantUncertainDeliveries lists a delegated customer's deliveries whose
// outcome is unknown. The customer must allow the release class.
func (s *Service) ListTenantUncertainDeliveries(ctx context.Context, actor Operator, customerID, cursor string, limit int) (uncertain.Page, error) {
	if err := s.requireOperator(actor); err != nil {
		return uncertain.Page{}, err
	}
	if err := s.authorize(ctx, actor, customerID, OpRead, ClassRelease); err != nil {
		return uncertain.Page{}, err
	}
	if s.uncertainDeliveries == nil {
		return uncertain.Page{}, ErrUncertainDeliveriesUnavailable
	}
	page, err := s.uncertainDeliveries.List(ctx, customerID, "", cursor, limit)
	if errors.Is(err, uncertain.ErrBadCursor) {
		return uncertain.Page{}, operatorInput(err)
	}
	return page, err
}

// RequestTenantUncertainRelease opens, or when the customer has approved it
// executes, the governed release of one delivery. It needs the lifecycle
// permission (the release exists to unblock suspension, erasure and restore),
// a delegation for suspend or offboard, and the customer's release class.
func (s *Service) RequestTenantUncertainRelease(ctx context.Context, actor Operator, customerID, ref string, in uncertain.ReleaseInput) (uncertain.ReleaseResult, error) {
	if err := s.requirePermission(ctx, actor, PermTenantsLifecycle); err != nil {
		return uncertain.ReleaseResult{}, err
	}
	if err := s.authorizeDelegation(ctx, actor, customerID, OpSuspend); err != nil {
		if s.authorizeDelegation(ctx, actor, customerID, OpOffboard) != nil {
			return uncertain.ReleaseResult{}, err
		}
	}
	if err := s.checkCustomerPermission(ctx, actor, customerID, ClassRelease, true); err != nil {
		return uncertain.ReleaseResult{}, err
	}
	if s.uncertainDeliveries == nil {
		return uncertain.ReleaseResult{}, ErrUncertainDeliveriesUnavailable
	}
	res, err := s.uncertainDeliveries.Release(ctx, customerID, "provider:"+actor.ID, ref, in)
	switch {
	case errors.Is(err, uncertain.ErrNotFound):
		return uncertain.ReleaseResult{}, ErrNotFound
	case errors.Is(err, orchestrator.ErrUncertainDeliveryNotAcknowledged), errors.Is(err, orchestrator.ErrUncertainDeliveryInvalid):
		return uncertain.ReleaseResult{}, operatorInput(err)
	}
	return res, err
}

func (h *handler) listUncertainDeliveries(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/uncertain-deliveries")
	limit := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			writeProviderError(w, operatorInput(errors.New("provider: limit must be an integer between 1 and 100")))
			return
		}
		limit = n
	}
	page, err := h.svc.ListTenantUncertainDeliveries(r.Context(), op, customerID, strings.TrimSpace(r.URL.Query().Get("cursor")), limit)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handler) releaseUncertainDelivery(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/release")
	customerID, ref, found := strings.Cut(rest, "/uncertain-deliveries/")
	if !found || customerID == "" || ref == "" || strings.Contains(customerID, "/") || strings.Contains(ref, "/") {
		http.NotFound(w, r)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason            string `json:"reason"`
		Acknowledge       string `json:"acknowledge"`
		ApprovalRequestID string `json:"approval_request_id"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeProviderError(w, operatorInput(errors.New("provider: release request must contain exactly one JSON object")))
		return
	}
	res, err := h.svc.RequestTenantUncertainRelease(r.Context(), op, customerID, ref, uncertain.ReleaseInput{
		Reason: body.Reason, Acknowledge: body.Acknowledge, ApprovalRequestID: body.ApprovalRequestID,
	})
	if err != nil {
		writeProviderError(w, err)
		return
	}
	status := http.StatusAccepted
	if res.State == "released" {
		status = http.StatusOK
	}
	writeJSON(w, status, res)
}

// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/uncertain"
)

// uncertainDeliveriesRoutes serves the listing of deliveries whose outcome is
// unknown and the governed operator release that clears them. A tenant
// administrator holds both: a release is the one way out of a refusal that
// never clears by waiting, so it follows the tenant's approval rule.
func (a *API) uncertainDeliveriesRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/uncertain-deliveries", opID: "listUncertainDeliveries", summary: "List deliveries whose outcome is unknown and that block suspending, erasing or restoring this tenant, by the tenant's own references",
			handler: a.listUncertainDeliveries, query: []param{{name: "limit", typ: "integer", desc: "maximum rows (1-100, default 20)"}, {name: "cursor", typ: "string", desc: "sealed cursor from a previous page"}},
			resSchema: "UncertainDeliveryList", successCode: "200", perm: authz.Wildcard},
		{method: "POST", path: "/api/v1/uncertain-deliveries/{ref}/release", opID: "releaseUncertainDelivery", summary: "Release one uncertain delivery: open the governed approval request over its exact markers, or execute an approved one (administrator only)",
			handler: a.releaseUncertainDelivery, pathParams: []param{pathInteger("ref", "the tenant's reference for the delivery, as listed")}, handlerOwnsPathIDs: true,
			reqSchema: "UncertainDeliveryReleaseInput", resSchema: "UncertainDeliveryRelease", successCode: "200", mutation: true, perm: authz.Wildcard,
			responseOverrides: map[string]Response{"202": {Description: "The approval request is open and nothing is released yet", Content: map[string]MediaType{"application/json": {Schema: ref("UncertainDeliveryRelease")}}}}},
	}
}

func (a *API) uncertainService() (*uncertain.Service, error) {
	if a.orch == nil || a.store == nil {
		return nil, errStatus(http.StatusNotImplemented, "uncertain-delivery release is not available on this deployment")
	}
	return uncertain.New(a.orch), nil
}

func (a *API) listUncertainDeliveries(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	service, err := a.uncertainService()
	if err != nil {
		a.writeError(w, err)
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	// A token without a person has opened no request.
	caller, _ := requestPrincipalSubject(r.Context())
	page, err := service.List(r.Context(), tenantID, caller, strings.TrimSpace(r.URL.Query().Get("cursor")), limit)
	if errors.Is(err, uncertain.ErrBadCursor) {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, page)
}

type uncertainDeliveryReleaseBody struct {
	Reason            string `json:"reason"`
	Acknowledge       string `json:"acknowledge"`
	ApprovalRequestID string `json:"approval_request_id"`
}

//trstctl:mutation
func (a *API) releaseUncertainDelivery(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseHostTokenOnClaimedTenant(ctx, tenantID, "the release of an uncertain delivery"); err != nil {
			return 0, nil, err
		}
		service, err := a.uncertainService()
		if err != nil {
			return 0, nil, err
		}
		var body uncertainDeliveryReleaseBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		actor, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		res, err := service.Release(ctx, tenantID, actor, r.PathValue("ref"), uncertain.ReleaseInput{
			Reason: body.Reason, Acknowledge: body.Acknowledge, ApprovalRequestID: body.ApprovalRequestID,
		})
		if err != nil {
			return 0, nil, uncertainReleaseAPIError(err)
		}
		if res.State == "released" {
			return http.StatusOK, res, nil
		}
		return http.StatusAccepted, res, nil
	})
}

// uncertainReleaseAPIError maps a release refusal to its HTTP answer.
func uncertainReleaseAPIError(err error) error {
	switch {
	case errors.Is(err, uncertain.ErrNotFound):
		return errStatus(http.StatusNotFound, "no uncertain delivery with that reference")
	case errors.Is(err, orchestrator.ErrUncertainDeliveryNotAcknowledged), errors.Is(err, orchestrator.ErrUncertainDeliveryInvalid):
		return errStatusFrom(http.StatusUnprocessableEntity, err)
	case errors.Is(err, orchestrator.ErrUncertainDeliveryLive):
		return errStatusFrom(http.StatusConflict, err)
	case errors.Is(err, orchestrator.ErrUncertainDeliveryChanged):
		return errStatusFrom(http.StatusConflict, err)
	case errors.Is(err, store.ErrApprovalNotReady):
		return errStatus(http.StatusConflict, "the release approval request has not reached its approvals yet; have it approved, then repeat this release naming approval_request_id")
	}
	return approvalAPIError(err)
}

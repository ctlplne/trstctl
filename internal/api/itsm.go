// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/tenantview"
)

type serviceNowTicketRequest struct {
	InstanceURL          string `json:"instance_url"`
	Table                string `json:"table"`
	TokenRef             string `json:"token_ref"`
	ShortDescription     string `json:"short_description"`
	Description          string `json:"description"`
	Category             string `json:"category"`
	Urgency              string `json:"urgency"`
	Impact               string `json:"impact"`
	CorrelationID        string `json:"correlation_id"`
	AllowPrivateEndpoint bool   `json:"allow_private_endpoint"`

	// tenantID is the caller's tenant, matched against a tenant-bound binding.
	// anyTenant skips that match for a check that only asks whether some
	// binding approves the destination; delivery matches the real tenant.
	tenantID  string
	anyTenant bool
}

// ServiceNowBinding is an operator-approved ServiceNow egress binding. API callers
// can submit ticket content, but they cannot choose a new destination URL or
// credential reference at request time.
type ServiceNowBinding struct {
	// TenantID names the one tenant that may use the binding (C0091). A
	// binding without one matches no request.
	TenantID             string   `json:"tenant_id,omitempty"`
	InstanceURL          string   `json:"instance_url"`
	TokenRef             string   `json:"token_ref"`
	RelayOnly            bool     `json:"relay_only,omitempty"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
}

type itsmTicketResponse struct {
	ID             string `json:"id"`
	TenantID       string `json:"tenant_id"`
	Provider       string `json:"provider"`
	Destination    string `json:"destination"`
	Table          string `json:"table"`
	Status         string `json:"status"`
	OutboxID       int64  `json:"outbox_id"`
	IdempotencyKey string `json:"idempotency_key"`
	CreatedAt      string `json:"created_at"`
}

//trstctl:mutation
func (a *API) createServiceNowTicket(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var raw json.RawMessage
		if err := decodeJSON(r, &raw); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "request body must be a JSON object")
		}
		if containsInlineSecret(obj) {
			return 0, nil, errStatus(http.StatusBadRequest, "request may contain credential references, not inline secret values")
		}
		var req serviceNowTicketRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "invalid ServiceNow ticket request")
		}
		table, ok := orchestrator.NormalizeServiceNowTable(req.Table)
		if !ok {
			return 0, nil, errStatus(http.StatusBadRequest, "table must be incident, change_request, or sc_task")
		}
		if strings.TrimSpace(req.InstanceURL) == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "instance_url is required")
		}
		if _, err := url.ParseRequestURI(strings.TrimSpace(req.InstanceURL)); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "instance_url must be an absolute URL")
		}
		if strings.TrimSpace(req.TokenRef) == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "token_ref is required")
		}
		if strings.TrimSpace(req.ShortDescription) == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "short_description is required")
		}
		req.tenantID = tenantID
		binding, err := a.approvedServiceNowBinding(req, false)
		if err != nil {
			return 0, nil, err
		}
		req.InstanceURL = binding.InstanceURL
		req.TokenRef = binding.TokenRef
		req.AllowPrivateEndpoint = binding.AllowPrivateEndpoint
		if req.AllowPrivateEndpoint {
			if err := a.requirePrivateEgressPermission(ctx, tenantID); err != nil {
				return 0, nil, err
			}
		}
		queued, err := a.orch.RequestServiceNowTicket(ctx, tenantID, orchestrator.ServiceNowTicketRequest{
			InstanceURL:          req.InstanceURL,
			Table:                table,
			TokenRef:             req.TokenRef,
			ShortDescription:     req.ShortDescription,
			Description:          req.Description,
			Category:             req.Category,
			Urgency:              req.Urgency,
			Impact:               req.Impact,
			CorrelationID:        req.CorrelationID,
			AllowPrivateEndpoint: req.AllowPrivateEndpoint,
			PrivateEgressCIDRs:   append([]string(nil), binding.PrivateEgressCIDRs...),
		})
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, toITSMTicketResponse(queued), nil
	})
}

type serviceNowTicketCloseRequest struct {
	CloseNotes string `json:"close_notes"`
}

//trstctl:mutation
func (a *API) closeServiceNowTicket(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req serviceNowTicketCloseRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.CloseNotes = strings.TrimSpace(req.CloseNotes)
		if req.CloseNotes == "" || len(req.CloseNotes) > 1000 {
			return 0, nil, errStatus(http.StatusBadRequest, "close_notes is required (at most 1000 characters)")
		}
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "ServiceNow ITSM integration is not configured")
		}
		queued, err := a.orch.CloseServiceNowTicket(ctx, tenantID, r.PathValue("id"), req.CloseNotes)
		if errors.Is(err, orchestrator.ErrTicketNotOpenedHere) {
			return 0, nil, errStatus(http.StatusNotFound, "no ServiceNow ticket was opened from trstctl with this id; use the id that creating the ticket returned")
		}
		if errors.Is(err, orchestrator.ErrTicketCloseConflict) {
			return 0, nil, errStatus(http.StatusConflict, "this ticket is already being closed with other notes")
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, toITSMTicketResponse(queued), nil
	})
}

func (a *API) approvedServiceNowBinding(req serviceNowTicketRequest, relayOnly bool) (ServiceNowBinding, error) {
	return matchServiceNowBinding(a.serviceNowBindings, req, relayOnly)
}

// MatchServiceNowBinding re-matches a queued ServiceNow ticket or incident
// closure against the operator's ServiceNow bindings as they are now (CR-008),
// exactly as the API matched it when the row was queued: the normalized
// instance URL, the trimmed token reference, a binding that is not relay_only
// and the same allow_private_endpoint. The match carries the binding's current
// private egress CIDRs, so a narrowed grant applies to queued rows at once and
// a reordered list changes nothing.
func MatchServiceNowBinding(bindings []ServiceNowBinding, tenantID, instanceURL, tokenRef string, allowPrivateEndpoint bool) (ServiceNowBinding, error) {
	return matchServiceNowBinding(bindings, serviceNowTicketRequest{InstanceURL: instanceURL, TokenRef: tokenRef,
		AllowPrivateEndpoint: allowPrivateEndpoint, tenantID: tenantID}, false)
}

func matchServiceNowBinding(bindings []ServiceNowBinding, req serviceNowTicketRequest, relayOnly bool) (ServiceNowBinding, error) {
	if len(bindings) == 0 {
		return ServiceNowBinding{}, errStatus(http.StatusServiceUnavailable, "ServiceNow ITSM integration is not configured")
	}
	instanceURL, err := normalizeServiceNowInstanceURL(req.InstanceURL)
	if err != nil {
		return ServiceNowBinding{}, errStatus(http.StatusBadRequest, "instance_url must be an absolute HTTP(S) URL without credentials, query, or fragment")
	}
	tokenRef := strings.TrimSpace(req.TokenRef)
	for _, raw := range bindings {
		allowedURL, err := normalizeServiceNowInstanceURL(raw.InstanceURL)
		if err != nil {
			continue
		}
		// A binding with no tenant matches nobody: configuration refuses one,
		// and a binding built some other way must not open the operator's
		// credential to every tenant (C0091).
		bound := strings.TrimSpace(raw.TenantID)
		if bound == "" || (!req.anyTenant && bound != req.tenantID) {
			continue
		}
		if instanceURL == allowedURL &&
			tokenRef == strings.TrimSpace(raw.TokenRef) &&
			relayOnly == raw.RelayOnly &&
			req.AllowPrivateEndpoint == raw.AllowPrivateEndpoint {
			privateCIDRs := cleanAPIStringList(raw.PrivateEgressCIDRs)
			if raw.AllowPrivateEndpoint {
				if len(privateCIDRs) == 0 {
					return ServiceNowBinding{}, errStatus(http.StatusServiceUnavailable, "operator-approved private ServiceNow binding has no private_egress_cidrs grant")
				}
				if err := validatePrivateEgressCIDRs(privateCIDRs); err != nil {
					return ServiceNowBinding{}, errStatusFrom(http.StatusServiceUnavailable, err)
				}
			}
			return ServiceNowBinding{
				TenantID:             strings.TrimSpace(raw.TenantID),
				InstanceURL:          allowedURL,
				TokenRef:             tokenRef,
				RelayOnly:            raw.RelayOnly,
				AllowPrivateEndpoint: raw.AllowPrivateEndpoint,
				PrivateEgressCIDRs:   privateCIDRs,
			}, nil
		}
	}
	if relayOnly {
		return ServiceNowBinding{}, errStatus(http.StatusBadRequest, "instance_url and token_ref must match an operator-approved relay_only ServiceNow binding")
	}
	return ServiceNowBinding{}, errStatus(http.StatusBadRequest, "instance_url, token_ref, and allow_private_endpoint must match an operator-approved ServiceNow binding")
}

func normalizeServiceNowInstanceURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errStatus(http.StatusBadRequest, "instance_url must use http or https")
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errStatus(http.StatusBadRequest, "instance_url must be an absolute URL without credentials, query, or fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

func (a *API) requirePrivateEgressPermission(ctx context.Context, tenantID string) error {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok {
		return errStatus(http.StatusUnauthorized, "missing authenticated principal")
	}
	target := authz.Scope{TenantID: tenantID}
	if !principal.Can(authz.PrivateEgress, target) {
		return errStatus(http.StatusForbidden, "forbidden: requires "+string(authz.PrivateEgress))
	}
	return nil
}

func toITSMTicketResponse(q orchestrator.ITSMTicketQueued) itsmTicketResponse {
	return itsmTicketResponse{
		ID: q.ID, TenantID: q.TenantID, Provider: q.Provider, Destination: q.Destination,
		Table: q.Table, Status: q.Status, OutboxID: tenantview.MaskID(q.TenantID, tenantview.OutboxID, q.OutboxID), IdempotencyKey: q.IdempotencyKey,
		CreatedAt: q.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}

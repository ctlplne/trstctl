// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
)

// Identities of the Workload API: who holds which certificate, and how to end it.

// ErrWorkloadIdentityNotFound means no identity, certificate or hold matches.
var ErrWorkloadIdentityNotFound = errors.New("no Workload API identity, certificate or hold matches")

// WorkloadCertificate is one unexpired certificate of an identity.
type WorkloadCertificate struct {
	Serial   string    `json:"serial"`
	NotAfter time.Time `json:"not_after"`
	Revoked  bool      `json:"revoked"`
}

// WorkloadIdentity is one identity on one host.
type WorkloadIdentity struct {
	SPIFFEID         string                `json:"spiffe_id"`
	Host             string                `json:"host"`
	EntryPresent     bool                  `json:"entry_present"`
	Selectors        []string              `json:"selectors,omitempty"`
	LifetimeSeconds  int64                 `json:"lifetime_seconds,omitempty"`
	Certificates     []WorkloadCertificate `json:"certificates"`
	LastIssuedAt     *time.Time            `json:"last_issued_at,omitempty"`
	Held             bool                  `json:"held"`
	HeldBy           string                `json:"held_by,omitempty"`
	HeldAt           *time.Time            `json:"held_at,omitempty"`
	Reason           string                `json:"reason,omitempty"`
	HostTookChangeAt *time.Time            `json:"host_took_change_at,omitempty"`
	HostUpToDate     bool                  `json:"host_up_to_date"`
}

// WorkloadRevocationPlan is what a revocation does.
type WorkloadRevocationPlan struct {
	SPIFFEID     string                `json:"spiffe_id"`
	Certificates []WorkloadCertificate `json:"certificates"`
	Hosts        []string              `json:"hosts"`
	Held         bool                  `json:"held"`
	LastExpiry   time.Time             `json:"last_expiry"`
	Consequences []string              `json:"consequences"`
}

// WorkloadIdentityService is the control plane's record of Workload API identities.
type WorkloadIdentityService interface {
	WorkloadIdentities(ctx context.Context, tenantID string) ([]WorkloadIdentity, error)
	PlanWorkloadRevocation(ctx context.Context, tenantID, spiffeID, serial string) (WorkloadRevocationPlan, error)
	RevokeWorkloadIdentity(ctx context.Context, tenantID, by, spiffeID, serial, reason string) (WorkloadRevocationPlan, error)
	ReleaseWorkloadIdentity(ctx context.Context, tenantID, by, spiffeID, reason string) error
}

// WithWorkloadIdentities wires the record of Workload API identities.
func WithWorkloadIdentities(service WorkloadIdentityService) Option {
	return func(c *config) { c.workloadIdentities = service }
}

type workloadIdentityList struct {
	Items []WorkloadIdentity `json:"items"`
}

type workloadRevokeRequest struct {
	SPIFFEID string `json:"spiffe_id"`
	Serial   string `json:"serial,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type workloadReleaseRequest struct {
	SPIFFEID string `json:"spiffe_id"`
	Reason   string `json:"reason"`
}

func (a *API) workloadIdentityRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/workloads/identities", opID: "listWorkloadIdentities",
			summary: "List the Workload API identities, their unexpired certificates, and whether each host took the latest change",
			handler: a.listWorkloadIdentities, resSchema: "WorkloadIdentityList", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/workloads/identities/revocation-preview", opID: "previewWorkloadIdentityRevocation",
			summary: "Review what revoking a Workload API identity or one certificate of it does, without changing anything",
			handler: a.previewWorkloadIdentityRevocation, reqSchema: "WorkloadIdentityRevokeRequest",
			resSchema: "WorkloadRevocationPlan", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/workloads/identities/revoke", opID: "revokeWorkloadIdentity",
			summary: "Revoke a Workload API identity or one certificate of it, and hold it until a release",
			handler: a.revokeWorkloadIdentity, reqSchema: "WorkloadIdentityRevokeRequest",
			resSchema: "WorkloadRevocationPlan", successCode: "200", mutation: true, perm: authz.CertsRevoke},
		{method: "POST", path: "/api/v1/workloads/identities/release", opID: "releaseWorkloadIdentity",
			summary: "Release a held Workload API identity so that it gets certificates again",
			handler: a.releaseWorkloadIdentity, reqSchema: "WorkloadIdentityReleaseRequest",
			successCode: "204", mutation: true, perm: authz.CertsRevoke},
	}
}

func (a *API) workloadIdentityError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrWorkloadIdentityNotFound) {
		err = errStatusFrom(http.StatusNotFound, err)
	}
	a.writeError(w, err)
}

func (a *API) workloadRead(w http.ResponseWriter, r *http.Request) (string, bool) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return "", false
	}
	if a.workloadIdentities == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "this control plane serves no workload identity"))
		return "", false
	}
	return tenantID, true
}

func (a *API) listWorkloadIdentities(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.workloadRead(w, r)
	if !ok {
		return
	}
	items, err := a.workloadIdentities.WorkloadIdentities(r.Context(), tenantID)
	if err != nil {
		a.workloadIdentityError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, workloadIdentityList{Items: items})
}

func (a *API) previewWorkloadIdentityRevocation(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.workloadRead(w, r)
	if !ok {
		return
	}
	var req workloadRevokeRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	plan, err := a.workloadIdentities.PlanWorkloadRevocation(r.Context(), tenantID, strings.TrimSpace(req.SPIFFEID), strings.TrimSpace(req.Serial))
	if err != nil {
		a.workloadIdentityError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, plan)
}

// workloadCommand is the common start of revoke and release.
func (a *API) workloadCommand(fn func(ctx context.Context, tenantID, by string) (int, any, error)) func(context.Context, string) (int, any, error) {
	return func(ctx context.Context, tenantID string) (int, any, error) {
		if a.workloadIdentities == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "this control plane serves no workload identity")
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		status, out, err := fn(ctx, tenantID, principal.Subject)
		if errors.Is(err, ErrWorkloadIdentityNotFound) {
			err = errStatusFrom(http.StatusNotFound, err)
		}
		return status, out, err
	}
}

//trstctl:mutation
func (a *API) revokeWorkloadIdentity(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), a.workloadCommand(func(ctx context.Context, tenantID, by string) (int, any, error) {
		var req workloadRevokeRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.Reason == "" {
			req.Reason = string(crypto.RevocationReasonKeyCompromise)
		}
		if !crypto.IsRevocationActionReason(req.Reason) {
			return 0, nil, errStatus(http.StatusBadRequest, "give one RFC 5280 revocation reason, such as keyCompromise or cessationOfOperation")
		}
		plan, err := a.workloadIdentities.RevokeWorkloadIdentity(ctx, tenantID, by, strings.TrimSpace(req.SPIFFEID), strings.TrimSpace(req.Serial), req.Reason)
		return http.StatusOK, plan, err
	}))
}

//trstctl:mutation
func (a *API) releaseWorkloadIdentity(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), a.workloadCommand(func(ctx context.Context, tenantID, by string) (int, any, error) {
		var req workloadReleaseRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if strings.TrimSpace(req.Reason) == "" || len(req.Reason) > 500 {
			return 0, nil, errStatus(http.StatusBadRequest, "say why the identity may get certificates again (reason, at most 500 characters)")
		}
		return http.StatusNoContent, nil, a.workloadIdentities.ReleaseWorkloadIdentity(ctx, tenantID, by, strings.TrimSpace(req.SPIFFEID), strings.TrimSpace(req.Reason))
	}))
}

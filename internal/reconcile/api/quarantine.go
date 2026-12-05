// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
)

// Quarantines is the quarantine state the operator surface reads and the
// signed override it applies (N0054).
//
// A divergence witness quarantines an authority and refuses the tenant's
// orchestrated issuance. A later round in which the witness's authorities agree
// releases it on its own; this surface is how an operator sees what is held and,
// when the cause is understood but the authorities will not converge, releases
// it with an override signed by a configured operator key. The signature, not
// the route permission, is the control: without a configured key no override
// is accepted.
type Quarantines interface {
	OpenQuarantines(tenantID string) []quarantine.Record
	OverrideConfigured() bool
	OverrideRelease(ctx context.Context, idempotencyKey string, override quarantine.OperatorOverride) (quarantine.OverrideDecision, error)
}

// QuarantineList is the served list of a tenant's open quarantines.
type QuarantineList struct {
	Quarantines []quarantine.Record `json:"quarantines"`
	// OverrideConfigured says whether a signed operator override can be
	// accepted at all; false means only an agreeing round releases.
	OverrideConfigured bool `json:"override_configured"`
}

// QuarantineRelease is the served result of an accepted override.
type QuarantineRelease struct {
	Released bool              `json:"released"`
	Record   quarantine.Record `json:"record"`
}

func handleQuarantines(a *api.API, q Quarantines) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			a.WriteProblemUnauthorized(w)
			return
		}
		out := QuarantineList{Quarantines: []quarantine.Record{}}
		if q != nil {
			out.Quarantines = append(out.Quarantines, q.OpenQuarantines(tenantID)...)
			out.OverrideConfigured = q.OverrideConfigured()
		}
		a.WriteJSON(w, http.StatusOK, out)
	}
}

func handleQuarantineRelease(a *api.API, q Quarantines) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idempotencyKey := r.Header.Get("Idempotency-Key")
		a.Mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
			var override quarantine.OperatorOverride
			if err := api.DecodeJSON(r, &override); err != nil {
				return 0, nil, api.ErrWithStatus(http.StatusBadRequest, err)
			}
			if q == nil || !q.OverrideConfigured() {
				return 0, nil, api.ErrStatus(http.StatusConflict, "no quarantine override keys are configured; a quarantine is released when a later round finds its authorities in agreement")
			}
			// The signed tenant must be the caller's: an override signed for
			// another tenant is never applied here, whatever its signature.
			if strings.TrimSpace(override.TenantID) != tenantID {
				return 0, nil, api.ErrStatus(http.StatusForbidden, "the override is signed for another tenant")
			}
			decision, err := q.OverrideRelease(ctx, idempotencyKey, override)
			if errors.Is(err, quarantine.ErrInvalidOverride) {
				return 0, nil, api.ErrStatus(http.StatusConflict, "override not accepted: it must name an open quarantine and its witness, and be signed by a configured override key")
			}
			if err != nil {
				return 0, nil, err
			}
			return http.StatusOK, QuarantineRelease{Released: decision.Released, Record: decision.Record}, nil
		})
	}
}

// QuarantineRoutes declares the quarantine surface.
func QuarantineRoutes(q Quarantines) []api.LicensedRoute {
	return []api.LicensedRoute{
		{
			Method:         http.MethodGet,
			Path:           "/api/v1/reconcile/quarantines",
			OperationID:    "listReconcileQuarantines",
			Summary:        "List the authorities quarantined by a reconciliation witness",
			Handler:        func(a *api.API) http.HandlerFunc { return handleQuarantines(a, q) },
			ResponseSchema: "ReconcileQuarantineList",
			SuccessCode:    "200",
			Permission:     authz.CertsRead,
		},
		{
			Method:         http.MethodPost,
			Path:           "/api/v1/reconcile/quarantines/release",
			OperationID:    "releaseReconcileQuarantine",
			Summary:        "Release a reconciliation quarantine with a signed operator override (idempotent)",
			Handler:        func(a *api.API) http.HandlerFunc { return handleQuarantineRelease(a, q) },
			RequestSchema:  "ReconcileQuarantineOverride",
			ResponseSchema: "ReconcileQuarantineRelease",
			SuccessCode:    "200",
			Mutation:       true,
			Permission:     authz.PolicyWrite,
		},
	}
}

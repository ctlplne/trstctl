// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
)

// SCEPIssuerPosture is which CA signs the certificate that SCEP answers with, for one tenant.
type SCEPIssuerPosture struct {
	// Served is true when this tenant's SCEP mount is running.
	Served bool
	// Managed is true when the CA that signs the devices signs it.
	Managed bool
	// Fallback is why the built-in issuing CA signs although the profile binds a managed CA:
	// constraints, signing or unavailable. Empty when no managed CA was wanted.
	Fallback string
}

// SCEPIssuerPostureFunc reads the posture for a tenant.
type SCEPIssuerPostureFunc func(ctx context.Context, tenantID string) SCEPIssuerPosture

// WithSCEPIssuerPosture attaches the reader of which CA answers SCEP.
func WithSCEPIssuerPosture(read SCEPIssuerPostureFunc) Option {
	return func(c *config) { c.scepIssuerPosture = read }
}

// SCEPIssuer says which CA answers SCEP clients.
type SCEPIssuer struct {
	Served bool `json:"served"`
	// CA is "managed" when the CA that signs the devices answers, and "built_in" when the built-in
	// issuing CA does.
	CA string `json:"ca"`
	// Fallback is why the built-in CA answers when a managed CA was wanted.
	Fallback string `json:"fallback,omitempty"`
	Detail   string `json:"detail"`
}

func (a *API) getSCEPIssuer(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var posture SCEPIssuerPosture
	if a.scepIssuerPosture != nil {
		posture = a.scepIssuerPosture(r.Context(), tenantID)
	}
	out := SCEPIssuer{Served: posture.Served, CA: "built_in", Fallback: posture.Fallback}
	if posture.Managed {
		out.CA = "managed"
	}
	out.Detail = "SCEP is not served for this organization."
	if posture.Served {
		out.Detail = raTrustDetail(posture.Managed, posture.Fallback)
	}
	a.writeJSON(w, http.StatusOK, out)
}

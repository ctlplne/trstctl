// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// M0084 (owner decision 2026-12-05): the tenant's CAA issuer. Set, the
// tenant's ACME server checks live CAA records for every order before it is
// finalized, whichever challenge validated it. Unset, there is no tenant-wide
// check.

const acmeCAAPolicyGuidance = "With an issuer set, every ACME order in this tenant is checked against live CAA " +
	"records just before it is finalized: http-01, dns-01, tls-alpn-01, dns-persist-01, device-attest-01 and " +
	"pre-authorized orders read the issue or issuewild property, and email orders read issuemail on the mail " +
	"domain. An order is refused with the ACME caa error when the records name another CA, and when the lookup " +
	"fails. A name with no CAA record anywhere up its tree is not restricted. With no issuer set there is no " +
	"tenant-wide check; a managed DNS zone's own CAA issuer still applies to that zone."

// acmeCAAPolicyRoutes serves the tenant's CAA issuer setting.
func (a *API) acmeCAAPolicyRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/acme/caa-policy", opID: "getACMECAAPolicy", summary: "Read the CAA issuer this tenant's ACME server checks every order against", handler: a.getACMECAAPolicy, resSchema: "ACMECAAPolicy", successCode: "200", perm: authz.IssuersRead},
		{method: "PUT", path: "/api/v1/acme/caa-policy", opID: "putACMECAAPolicy", summary: "Set or clear the CAA issuer this tenant's ACME server checks every order against", handler: a.putACMECAAPolicy, reqSchema: "ACMECAAPolicyInput", resSchema: "ACMECAAPolicy", successCode: "200", mutation: true, perm: authz.IssuersWrite},
	}
}

type acmeCAAPolicyBody struct {
	IssuerDomain *string `json:"issuer_domain"`
}

type acmeCAAPolicyResponse struct {
	Enforced     bool   `json:"enforced"`
	IssuerDomain string `json:"issuer_domain"`
	SetBy        string `json:"set_by,omitempty"`
	SetAt        string `json:"set_at,omitempty"`
	Guidance     string `json:"guidance"`
}

func acmeCAAPolicyFrom(p store.ACMECAAPolicy) acmeCAAPolicyResponse {
	out := acmeCAAPolicyResponse{Enforced: p.IssuerDomain != "", IssuerDomain: p.IssuerDomain, SetBy: p.SetBy,
		Guidance: acmeCAAPolicyGuidance}
	if !p.SetAt.IsZero() {
		out.SetAt = p.SetAt.UTC().Format(time.RFC3339)
	}
	return out
}

func (a *API) getACMECAAPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	policy, _, err := a.store.ACMECAAPolicyFor(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, acmeCAAPolicyFrom(policy))
}

//trstctl:mutation
func (a *API) putACMECAAPolicy(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var body acmeCAAPolicyBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if body.IssuerDomain == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "issuer_domain is required; send an empty string to turn the check off")
		}
		set, err := a.orch.SetACMECAAPolicy(ctx, tenantID, *body.IssuerDomain, principalSubject(ctx))
		if errors.Is(err, orchestrator.ErrACMECAAIssuerDomain) {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, acmeCAAPolicyFrom(store.ACMECAAPolicy{TenantID: tenantID, IssuerDomain: set.IssuerDomain,
			SetBy: set.SetBy, SetAt: set.SetAt}), nil
	})
}

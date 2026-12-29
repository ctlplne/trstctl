// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/tenantnames"
)

// TenantDNSNames is what the built-in issuing CA may certify for the tenant, as the tenant
// itself sees it.
type TenantDNSNames struct {
	// FixedNames come from the settings file.
	FixedNames []string `json:"fixed_names"`
	// Names and Requested come from the injected source of recorded names.
	Names     []string              `json:"names"`
	Requested []tenantnames.Request `json:"requested"`
	// Limited reports whether the built-in issuing CA signs only assigned names at all.
	Limited bool `json:"limited"`
	// CanRequest reports whether there is somebody to ask for one more.
	CanRequest bool `json:"can_request"`
}

// WithPlatformNames gives the API the names that the built-in issuing CA signs, and the source
// of the recorded ones, which may be nil.
func WithPlatformNames(book tenantnames.Book, recorded tenantnames.Source) Option {
	return func(c *config) { c.platformNames, c.recordedNames = book, recorded }
}

func (a *API) tenantDNSNames(ctx context.Context, tenantID string) (TenantDNSNames, error) {
	assigned, err := a.platformNames.For(ctx, tenantID)
	if err != nil {
		return TenantDNSNames{}, err
	}
	out := TenantDNSNames{FixedNames: append([]string{}, assigned.File...), Names: append([]string{}, assigned.Recorded...),
		Requested: []tenantnames.Request{}, Limited: assigned.Shared}
	if a.recordedNames == nil {
		return out, nil
	}
	waiting, canAsk, err := a.recordedNames.Requests(ctx, tenantID)
	if err != nil {
		return TenantDNSNames{}, err
	}
	out.Requested, out.CanRequest = append(out.Requested, waiting...), canAsk
	return out, nil
}

func (a *API) dnsNameRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/tenant/dns-names", opID: "getTenantDNSNames", summary: "List the DNS names that the built-in issuing CA may certify for this tenant, and the names asked for", handler: a.getTenantDNSNames, resSchema: "TenantDNSNames", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/tenant/dns-names/requests", opID: "requestDNSName", summary: "Ask the managed-service provider to permit one more DNS name (administrator only)", handler: a.requestDNSName, reqSchema: "DNSNameInput", resSchema: "TenantDNSNames", successCode: "201", mutation: true, perm: authz.ProviderPermissionsWrite},
	}
}

func (a *API) getTenantDNSNames(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	names, err := a.tenantDNSNames(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, names)
}

//trstctl:mutation
func (a *API) requestDNSName(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		var body struct {
			Name string `json:"name"`
		}
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		name, err := tenantnames.Normalize(body.Name)
		if err != nil {
			return 0, nil, errStatusFrom(http.StatusBadRequest, err)
		}
		if a.recordedNames == nil {
			return 0, nil, errStatus(http.StatusConflict, tenantnames.ErrNothingToAsk.Error())
		}
		if slices.Contains(a.platformNames.File[tenantID], name) {
			return 0, nil, errStatus(http.StatusConflict, tenantnames.ErrHeld.Error())
		}
		if err := a.recordedNames.Ask(ctx, tenantID, name, principalSubject(ctx), key); err != nil {
			return 0, nil, dnsNameRefusal(err)
		}
		names, err := a.tenantDNSNames(ctx, tenantID)
		return http.StatusCreated, names, err
	})
}

func dnsNameRefusal(err error) error {
	for _, refusal := range []error{tenantnames.ErrNothingToAsk, tenantnames.ErrHeld, tenantnames.ErrTooManyRequests} {
		if errors.Is(err, refusal) {
			return errStatusFrom(http.StatusConflict, refusal)
		}
	}
	if errors.Is(err, tenantnames.ErrUnproven) {
		return errStatusFrom(http.StatusConflict, err)
	}
	if errors.Is(err, tenantnames.ErrTaken) {
		return errStatusFrom(http.StatusConflict, fmt.Errorf("%w; ask your provider, who can see which one and resolve it", tenantnames.ErrTaken))
	}
	return err
}

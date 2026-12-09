// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
)

// WithSetupStatus mounts GET /setup/status. status reports the install's
// first-run state: "unclaimed", "claimed" or "disabled". Like the /auth/*
// routes it lives outside the route registry, so it is not in the OpenAPI
// document or the CLI.
func WithSetupStatus(status func(context.Context) (string, error)) Option {
	return func(c *config) { c.setupStatus = status }
}

type setupStatusResponse struct {
	State string `json:"state"`
}

// getSetupStatus answers with the state word and nothing else: no tenant ID,
// no expiry, no timing detail. It is public and rate limited like the other
// pre-session routes.
func (a *API) getSetupStatus(w http.ResponseWriter, r *http.Request) {
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	state, err := a.setupStatus(r.Context())
	if err != nil {
		// The cause stays in the server; the caller learns only that it failed.
		w.Header().Set("Cache-Control", "no-store")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup status is unavailable"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.writeJSON(w, http.StatusOK, setupStatusResponse{State: state})
}

// setupUnclaimed reports whether local setup is available, for /auth/methods.
func (a *API) setupUnclaimed(ctx context.Context) bool {
	if a.setupStatus == nil {
		return false
	}
	state, err := a.setupStatus(ctx)
	return err == nil && state == "unclaimed"
}

// localSignInAvailable reports whether POST /auth/local/login is mounted and the
// install holds a local credential, for /auth/methods. It names no account.
func (a *API) localSignInAvailable(ctx context.Context) bool {
	if a.localSignIn == nil || a.auth == nil || a.auth.Sessions == nil || a.store == nil || a.orch == nil {
		return false
	}
	tenantID, ok, err := a.store.LocalSignInTenant(ctx)
	if err != nil || !ok {
		return false
	}
	p, err := a.store.LocalSigninPolicyFor(ctx, tenantID)
	return err == nil && p.Enabled
}

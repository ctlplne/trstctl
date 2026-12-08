// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

const localResetFailureDetail = "the reset link was not accepted; it may be wrong, expired or already used. Ask whoever runs the host to issue a new one with `trstctl admin local-signin reset`."

// localResetScopeKey keeps reset failures apart from claim failures in the
// per-network counters that share a scope.
func localResetScopeKey(source string) string { return "reset|" + source }

type localResetRequest struct {
	Code       localSecret `json:"code"`
	Username   string      `json:"username"`
	Passphrase localSecret `json:"passphrase"`
}

// authLocalReset serves POST /auth/local/reset: the one-time reset code that
// `trstctl admin local-signin reset` printed on the host, the account's user
// name and a new passphrase. It sets the passphrase, forgets the account's
// failure counters and ends every session of the account. It does not sign
// anyone in: the person signs in with the new passphrase. Like the claim, the
// code is checked first, a correct code is never refused by a throttle, and a
// failure answers one generic 401 (429 for a network over its failure budget).
func (a *API) authLocalReset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	if !a.requireSameOriginJSON(w, r) {
		return
	}
	ctx, l := r.Context(), a.localSignIn
	now := l.now()
	if l.failed {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	var req localResetRequest
	if err := decodeLDAPAuthBody(w, r, &req); err != nil {
		req.Code.wipe()
		req.Passphrase.wipe()
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid reset request"))
		return
	}
	defer req.Code.wipe()
	defer req.Passphrase.wipe()
	idemKey := r.Header.Get("Idempotency-Key")
	if !idempotencyKeyOK(idemKey) {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required"))
		return
	}
	username, ok := localUsername(req.Username)
	if !ok {
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, "the user name must be 3 to 64 letters, digits or . _ @ -"))
		return
	}
	if err := checkPassphrase(req.Passphrase, username); err != nil {
		a.writeError(w, errStatusFrom(http.StatusUnprocessableEntity, err))
		return
	}
	tenantID, tenantOK, err := a.store.LocalSignInTenant(ctx)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	source := localResetScopeKey(specialRouteSource(requestClientIP(r)))
	failed := func() {
		a.refuseClaimCodeWith(ctx, w, tenantID, store.LocalScopeClaimSource, source, now, localResetFailureDetail)
	}
	if !tenantOK {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localResetFailureDetail))
		return
	}
	accountKey := privacy.SubjectRef(tenantID, username)
	digest := changeDigest(idemKey, username)
	// The code first: one SHA-256 and a constant-time compare.
	active, found, err := a.store.ActiveLocalResetSecret(ctx, tenantID)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	if _, ok := store.CheckSetupSecret(active.SetupSecret, found, req.Code, now); !ok || active.SubjectRef != accountKey {
		// A retry of a reset that already succeeded (same Idempotency-Key) is told so
		// and repeats the idempotent clean-up; anything else is the generic refusal.
		if cred, have, err := a.store.LocalCredentialFor(ctx, tenantID, username); err == nil && have && cred.ChangeDigest == digest {
			a.finishLocalReset(ctx, w, tenantID, username, accountKey)
			return
		}
		failed()
		return
	}
	sealed, busy, err := a.hashAndSealPassphrase(ctx, tenantID, username, req.Passphrase)
	switch {
	case busy:
		a.writeHashBusy(w)
		return
	case err != nil:
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(sealed)
	err = a.orch.ConsumeLocalReset(ctx, orchestrator.ConsumeLocalResetInput{
		TenantID: tenantID, Username: username, Presented: req.Code,
		SealedHash: sealed, ChangeDigest: digest, Now: now,
	})
	switch {
	case errors.Is(err, orchestrator.ErrClaimRefused):
		failed()
		return
	case err != nil:
		a.writeError(w, err)
		return
	}
	a.finishLocalReset(ctx, w, tenantID, username, accountKey)
}

// finishLocalReset forgets the account's counters and ends its sessions; it is
// idempotent, so a retry after a failed revocation completes it.
func (a *API) finishLocalReset(ctx context.Context, w http.ResponseWriter, tenantID, username, accountKey string) {
	_ = a.store.ClearLocalAccountState(ctx, tenantID, accountKey)
	if err := a.auth.Sessions.RevokeSubjectContext(ctx, tenantID, username); err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "the passphrase was reset but the account's sessions could not be ended; submit the same request again"))
		return
	}
	a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "reset"})
}

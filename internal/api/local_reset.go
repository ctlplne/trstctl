// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const localResetFailureDetail = "the reset link was not accepted; it may be wrong, expired or already used. Ask whoever runs the host to issue a new one with `trstctl admin local-signin reset`."

// localResetScopeKey keeps reset failures apart from claim failures in the
// per-network counters that share a scope.
func localResetScopeKey(source string) string { return "reset|" + source }

// resetDigestDomain gives a reset its own retry digest, apart from the claim's
// and the passphrase change's.
const resetDigestDomain = "trstctl/local/reset/v1\x00"

// resetDigest recognizes a reset's own retry: route, tenant, account, the hash of
// the reset code and the Idempotency-Key. It holds no secret.
func resetCodeHash(code []byte) string {
	canonical, ok := firstrun.Normalize(code)
	if !ok {
		canonical = make([]byte, firstrun.SecretSymbols)
	}
	defer secret.Wipe(canonical)
	return firstrun.Hash(canonical)
}

func resetDigest(key, tenantID, accountKey, codeHash string) string {
	buf := []byte(resetDigestDomain + "/auth/local/reset\x00" + tenantID + "\x00" + accountKey + "\x00" + codeHash + "\x00" + key)
	defer secret.Wipe(buf)
	return crypto.SHA256Hex(buf)
}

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
// source-limited request checks the code before the shared failure budget, and a
// failure answers one generic 401 (429 for a network over its failure budget).
func (a *API) authLocalReset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.requireSameOriginJSON(w, r) {
		return
	}
	// Per-source budgets only: the process-wide ceiling is applied after a code is
	// found wrong, so a correct code is never refused by other sources' traffic.
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{SourceOnly: true}) {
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
		a.refuseClaimCodeWith(ctx, w, r, tenantID, store.LocalScopeClaimSource, source, now, localResetFailureDetail)
	}
	if !tenantOK {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localResetFailureDetail))
		return
	}
	accountKey := privacy.SubjectRef(tenantID, username)
	codeHash := resetCodeHash(req.Code)
	digest := resetDigest(idemKey, tenantID, accountKey, codeHash)
	// The code first, on every request, retries included: one SHA-256 and a
	// constant-time compare.
	active, found, err := a.store.ActiveLocalResetSecret(ctx, tenantID)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	if _, ok := store.CheckSetupSecret(active.SetupSecret, found, req.Code, now); !ok || active.SubjectRef != accountKey {
		// A reset's own retry is recognized only by the code: the presented code must
		// match a consumed link for this account, and the digest (route,
		// tenant, account, code hash and Idempotency-Key) must be the one the reset
		// recorded. Only then acknowledge the recorded result. Anything else,
		// a wrong code with a known key included, is the generic refusal and has no
		// effect.
		consumed, haveConsumed, cerr := a.store.ConsumedLocalResetSecret(ctx, tenantID, username, codeHash)
		cred, haveCred, kerr := a.store.LocalCredentialFor(ctx, tenantID, username)
		if cerr == nil && kerr == nil && haveConsumed && haveCred && now.Before(consumed.ExpiresAt) &&
			firstrun.Matches(consumed.Hash, req.Code) &&
			crypto.ConstantTimeEqual([]byte(cred.ChangeDigest), []byte(digest)) {
			if err := a.store.FinishLocalCredentialRecovery(ctx, tenantID, username, cred.Revision(), true, now); err != nil {
				if errors.Is(err, store.ErrLocalCredentialChanged) {
					failed()
					return
				}
				a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
				return
			}
			a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "reset"})
			return
		}
		failed()
		return
	}
	sealed, busy, err := a.hashAndSealPassphraseForEvent(ctx, tenantID, username, req.Passphrase, projections.LocalCredentialGrantSchemaVersion, projections.LocalResetEventID(tenantID, active.SecretID))
	switch {
	case busy:
		a.writeHashBusy(w)
		return
	case err != nil:
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(sealed.SealedHash)
	err = a.orch.ConsumeLocalReset(ctx, orchestrator.ConsumeLocalResetInput{
		TenantID: tenantID, Username: username, Presented: req.Code,
		Credential: sealed, ChangeDigest: digest, Now: l.now,
	})
	switch {
	case errors.Is(err, orchestrator.ErrClaimRefused):
		failed()
		return
	case err != nil:
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "reset"})
}

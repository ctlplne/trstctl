// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// localPassphraseRoutes serves the signed-in local administrator's passphrase
// change. Any signed-in role can reach it (capabilities:read is the floor every
// built-in role holds); the handler then requires a browser session that began
// with the local sign-in, a fresh sign-in, and the current passphrase.
func (a *API) localPassphraseRoutes() []route {
	return []route{
		{method: "POST", path: "/api/v1/auth/local/passphrase", opID: "changeLocalPassphrase",
			summary:   "Change the signed-in local administrator's passphrase (needs the current passphrase and a fresh sign-in)",
			handler:   a.changeLocalPassphrase,
			reqSchema: "LocalPassphraseChange", resSchema: "LocalPassphraseChanged", successCode: "200",
			consoleOnly: "needs the browser session that began with the local sign-in, a fresh sign-in and the current passphrase; a bearer token has none of these, and a passphrase is never a command-line argument",
			mutation:    true, sensitiveResponse: true, perm: authz.CapabilitiesRead},
	}
}

type localPassphraseChangeBody struct {
	CurrentPassphrase localSecret `json:"current_passphrase"`
	NewPassphrase     localSecret `json:"new_passphrase"`
}

type localPassphraseChangedResponse struct {
	Changed bool `json:"changed"`
}

// changeLocalPassphrase changes the passphrase of the local session's own
// account. The new hash goes in an auth.local.credential.set event; the
// passphrases never do. Every session of the account is then revoked and this
// browser is given a fresh one, so a stolen cookie does not survive the change.
//
// It does not use the shared request-body fingerprint of the idempotency
// recorder: that fingerprint is a hash of the whole body, and a stored hash of
// a passphrase is an offline guessing oracle. The binding is the subject, and a
// retry is recognized by the credential's own change digest instead.
//
//trstctl:mutation
func (a *API) changeLocalPassphrase(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if !idempotencyKeyOK(idempotencyKey) {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	if a.localSignIn == nil || a.auth == nil || a.auth.Sessions == nil || a.store == nil || a.orch == nil {
		a.writeProblem(w, problem.New(http.StatusNotFound, "local sign-in is not available on this install"))
		return
	}
	sess, ok := a.sessionFrom(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if sess.Source != "local" {
		a.writeProblem(w, problem.New(http.StatusForbidden, "only a local sign-in can change its passphrase"))
		return
	}
	now := a.localSignIn.now()
	if sess.AuthTime <= 0 || now.Sub(time.Unix(sess.AuthTime, 0)) > localStepUpWindow || time.Unix(sess.AuthTime, 0).After(now.Add(time.Minute)) {
		maxAge := int64(localStepUpWindow / time.Second)
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_user_authentication", error_description="A fresh sign-in is required", max_age="%d"`, maxAge))
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "changing the passphrase needs a fresh sign-in: sign in again and retry").
			WithExtension("error", "insufficient_user_authentication").WithExtension("max_age", maxAge))
		return
	}
	var body localPassphraseChangeBody
	if err := decodeJSON(r, &body); err != nil {
		body.CurrentPassphrase.wipe()
		body.NewPassphrase.wipe()
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	defer body.CurrentPassphrase.wipe()
	defer body.NewPassphrase.wipe()
	binding := "local-passphrase:" + privacy.SubjectRef(sess.TenantID, sess.Subject)
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		if tenantID != sess.TenantID {
			return 0, nil, errStatus(http.StatusForbidden, "forbidden: cross-tenant scope")
		}
		subject := sess.Subject
		if err := checkPassphrase(body.NewPassphrase, subject); err != nil {
			return 0, nil, errStatusFrom(http.StatusUnprocessableEntity, err)
		}
		cred, found, err := a.store.LocalCredentialFor(ctx, tenantID, subject)
		if err != nil {
			return 0, nil, err
		}
		if !found {
			return 0, nil, errStatus(http.StatusForbidden, "this account has no local passphrase")
		}
		digest := changeDigest(idempotencyKey, subject)
		accountKey := privacy.SubjectRef(tenantID, subject)
		if cred.ChangeDigest == digest {
			// This very change is already in place. A retry still ends the other
			// sessions and issues this browser's: the first attempt may have
			// committed the credential and then failed to revoke.
			return a.finishLocalPassphraseChange(ctx, w, r, tenantID, subject, accountKey, now, sess.LocalPolicyID)
		}
		if until, err := a.localBlockedUntil(ctx, tenantID, now, [2]string{store.LocalScopeAccount, accountKey}); err != nil {
			return 0, nil, err
		} else if until.After(now) {
			a.localPassphraseBackoff(w, until, now)
			return 0, nil, errStatus(http.StatusTooManyRequests, "too many failed attempts; try again later")
		}
		if string(body.CurrentPassphrase) == string(body.NewPassphrase) {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "the new passphrase must differ from the current one")
		}
		stored, err := a.credentialHash(ctx, tenantID, subject, cred)
		if err != nil {
			return 0, nil, err
		}
		defer secret.Wipe(stored)
		var matches bool
		if !a.localSignIn.withSlot(func() { matches, _ = crypto.VerifyArgon2id(stored, body.CurrentPassphrase) }) {
			w.Header().Set("Retry-After", "1")
			return 0, nil, errStatus(http.StatusTooManyRequests, "too many sign-ins are being checked right now; try again in a moment")
		}
		if !matches {
			_, _ = a.store.NoteLocalAccountFailure(ctx, tenantID, accountKey, now)
			return 0, nil, errStatus(http.StatusForbidden, "the current passphrase is not correct")
		}
		sealed, busy, err := a.hashAndSealPassphrase(ctx, tenantID, subject, body.NewPassphrase)
		if err != nil {
			return 0, nil, err
		}
		if busy {
			w.Header().Set("Retry-After", "1")
			return 0, nil, errStatus(http.StatusTooManyRequests, "too many sign-ins are being checked right now; try again in a moment")
		}
		defer secret.Wipe(sealed.SealedHash)
		if err := a.orch.SetLocalCredential(ctx, orchestrator.ChangeLocalCredentialInput{
			TenantID: tenantID, Subject: subject, Credential: sealed, ChangeDigest: digest, Now: now,
		}); err != nil {
			return 0, nil, err
		}
		return a.finishLocalPassphraseChange(ctx, w, r, tenantID, subject, accountKey, now, sess.LocalPolicyID)
	})
}

// finishLocalPassphraseChange runs what follows a committed credential change,
// and is safe to run again: it forgets the failure counters, ends every session
// of the account, and gives this browser a new one.
func (a *API) finishLocalPassphraseChange(ctx context.Context, w http.ResponseWriter, r *http.Request, tenantID, subject, accountKey string, now time.Time, policyID string) (int, any, error) {
	_ = a.store.ClearLocalSigninFailures(ctx, tenantID, store.LocalScopeAccount, accountKey)
	if err := a.auth.Sessions.RevokeSubjectContext(ctx, tenantID, subject); err != nil {
		return 0, nil, errStatus(http.StatusServiceUnavailable, "the passphrase changed but the other sessions could not be ended; retry the same request")
	}
	roles, ok := a.localMemberRoles(ctx, tenantID, subject)
	if !ok {
		return 0, nil, errStatus(http.StatusForbidden, "this account cannot sign in locally")
	}
	if err := a.issueLocalSession(w, r, tenantID, subject, roles, now, policyID); err != nil {
		return 0, nil, err
	}
	// The change retired every device cookie of the account; this browser gets one
	// for the new credential.
	a.setDeviceCookie(ctx, w, r, tenantID, subject, now)
	return http.StatusOK, localPassphraseChangedResponse{Changed: true}, nil
}

func (a *API) localPassphraseBackoff(w http.ResponseWriter, until, now time.Time) {
	wait := until.Sub(now)
	if wait < time.Second {
		wait = time.Second
	}
	w.Header().Set("Retry-After", fmt.Sprint(int(wait.Round(time.Second)/time.Second)))
}

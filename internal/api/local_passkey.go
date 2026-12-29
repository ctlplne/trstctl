// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	gouuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/passkey"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type localPasskeyRequest struct {
	orchestrator.PasskeyCeremony
	session    auth.Session
	freshUntil time.Time
}

// passkeyParty uses the same public origin and deployment scheme checks as
// passphrase sign-in. Read-only method discovery does not supply Origin.
func (a *API) passkeyParty(r *http.Request) (passkey.Party, error) {
	if a.preSessionHostRefusal(r) != "" {
		return passkey.Party{}, passkey.ErrOrigin
	}
	scheme, host, configured := a.publicOrigin()
	if !configured {
		scheme = "http"
		if a.auth != nil && a.auth.Secure {
			scheme = "https"
		}
		host = r.Host
	}
	return passkey.PartyForOrigin(scheme + "://" + host)
}

func (a *API) readPasskeyScope(w http.ResponseWriter, r *http.Request, purpose string) (localPasskeyRequest, bool) {
	var in localPasskeyRequest
	w.Header().Set("Cache-Control", "no-store")
	if !a.requireSameOriginJSON(w, r) || !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{Family: "passkey_" + purpose}) {
		return in, false
	}
	if hasTokenAuthHeader(r) {
		a.writeProblem(w, problem.New(http.StatusForbidden, "use this server's browser sign-in"))
		return in, false
	}
	party, err := a.passkeyParty(r)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, "passkeys need a server name"))
		return in, false
	}
	organization := a.namedOrganization(r, r.URL.Query().Get("organization"))
	if session, ok := a.sessionFrom(r); ok && purpose == "register" {
		organization = session.TenantID
	}
	tenant, found, err := a.localAccountsTenant(r.Context(), organization)
	if err != nil {
		a.writePasskeyError(w, err)
		return in, false
	}
	if !found {
		a.writePasskeyError(w, passkey.ErrVerification)
		return in, false
	}
	policy, err := a.store.LocalSigninPolicyFor(r.Context(), tenant)
	if err != nil {
		a.writePasskeyError(w, err)
		return in, false
	}
	if !policy.Enabled {
		a.writePasskeyError(w, store.ErrLocalSigninDisabled)
		return in, false
	}
	in.TenantID, in.PolicyID, in.Party = tenant, policy.LastDisabledID, party
	in.Scope = store.PasskeyScope{Purpose: purpose, RPID: party.ID(), Origin: party.Origin()}
	if purpose == "register" {
		if !a.enforceCSRFAnyMethod(w, r) {
			return in, false
		}
		session, ok := a.sessionFrom(r)
		now := a.localSignIn.now()
		if !ok || session.Source != "local" || session.TenantID != tenant || session.LocalPolicyID != policy.LastDisabledID {
			a.writePasskeyError(w, passkey.ErrVerification)
			return in, false
		}
		in.freshUntil = time.Unix(session.AuthTime, 0).Add(localStepUpWindow)
		if session.AuthTime <= 0 || !now.Before(in.freshUntil) || time.Unix(session.AuthTime, 0).After(now.Add(time.Minute)) {
			a.writeProblem(w, problem.New(http.StatusUnauthorized, "sign in again before adding a passkey"))
			return in, false
		}
		in.session = session
		in.Scope.Subject = session.Subject
		in.Scope.Binding = crypto.SHA256Sum([]byte("trstctl/passkey-register/" + session.ID))
	} else {
		// This browser generates one random, same-origin flow handle per login
		// attempt. Both POSTs must carry it. No credential enters a URL.
		encoded := r.Header.Get("X-Trstctl-Passkey-Flow")
		flow, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(flow) != 32 || base64.RawURLEncoding.EncodeToString(flow) != encoded {
			a.writePasskeyError(w, passkey.ErrVerification)
			return in, false
		}
		prior, allowed := a.localReauthentication(w, r, tenant, policy.LastDisabledID)
		if !allowed {
			return in, false
		}
		binding := "trstctl/passkey-login/" + policy.LastDisabledID + "/"
		if prior.Subject != "" {
			// Beginning a challenge, signing it and completing it must all
			// belong to the same browser session, even across two tabs.
			in.session = prior
			binding = "trstctl/passkey-reauth/" + policy.LastDisabledID + "/" + prior.ID + "/"
		}
		in.Scope.Binding = crypto.SHA256Sum(append([]byte(binding), flow...))
	}
	return in, true
}

func (a *API) writePasskeyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrPasskeyChallengeCapacity):
		a.writeProblem(w, problem.New(http.StatusTooManyRequests, "too many passkey requests; try again shortly"))
	case errors.Is(err, store.ErrPasskeyCommandConflict), errors.Is(err, store.ErrPasskeyRegistrationConflict):
		a.writeProblem(w, problem.New(http.StatusConflict, "passkey registration changed; start again"))
	case errors.Is(err, passkey.ErrVerification), errors.Is(err, store.ErrPasskeyChallengeUnavailable), errors.Is(err, store.ErrLocalSigninDisabled), errors.Is(err, store.ErrTenantMemberOffboarded):
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "the passkey request could not be verified; start again"))
	default:
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "passkey sign-in is temporarily unavailable"))
	}
}

func (a *API) beginLocalPasskey(purpose string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := a.readPasskeyScope(w, r, purpose)
		if !ok {
			return
		}
		command := r.Header.Get("Idempotency-Key")
		parsed, err := gouuid.Parse(command)
		if err != nil || parsed == gouuid.Nil || parsed.String() != command {
			a.writeProblem(w, problem.New(http.StatusBadRequest, "use a new UUID for Idempotency-Key"))
			return
		}
		var empty struct{}
		if err := decodeJSONWithLimitOptions(r, &empty, 1024, true); err != nil {
			a.writeProblem(w, problem.New(http.StatusBadRequest, "send an empty JSON object to begin"))
			return
		}
		var handle []byte
		var existing [][]byte
		if purpose == "register" {
			handle, err = a.store.PasskeyRegistrationHandle(r.Context(), in.TenantID, in.Scope.Subject, in.Scope.RPID)
			if err == nil {
				existing, err = a.store.LocalPasskeyIDs(r.Context(), in.TenantID, in.Scope.Subject, in.Scope.RPID)
			}
			if err != nil {
				a.writePasskeyError(w, err)
				return
			}
		}
		ch, err := a.store.BeginPasskeyChallenge(r.Context(), in.TenantID, in.Scope, command, handle)
		if err != nil {
			a.writePasskeyError(w, err)
			return
		}
		var options any = in.Party.LoginOptions(ch.Nonce)
		if purpose == "register" {
			options = in.Party.RegistrationOptions(in.Scope.Subject, ch.UserHandle, ch.Nonce, existing)
		}
		a.writeJSON(w, http.StatusOK, struct {
			ID      string `json:"challenge_id"`
			Options any    `json:"publicKey"`
		}{ch.ID, options})
	}
}

func (a *API) finishLocalPasskey(purpose string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := a.readPasskeyScope(w, r, purpose)
		if !ok {
			return
		}
		var body struct {
			ChallengeID string          `json:"challenge_id"`
			Credential  json.RawMessage `json:"credential"`
		}
		if err := decodeJSONWithLimitOptions(r, &body, passkey.MaxResponseSize+1024, true); err != nil || body.ChallengeID == "" || r.Header.Get("Idempotency-Key") != body.ChallengeID {
			a.writeProblem(w, problem.New(http.StatusBadRequest, "include the browser credential and use its challenge ID as Idempotency-Key"))
			return
		}
		in.ChallengeID, in.Response = body.ChallengeID, body.Credential
		if purpose == "register" {
			err := a.orch.RegisterLocalPasskey(r.Context(), orchestrator.PasskeyEnrollment{PasskeyCeremony: in.PasskeyCeremony, SessionHash: crypto.SHA256Hex([]byte(in.session.ID)), SessionRegistrationID: in.session.LocalPasskeyID, FreshUntil: in.freshUntil, Seal: a.localSignIn.cfg.Seal})
			if err != nil {
				a.writePasskeyError(w, err)
				return
			}
		} else {
			identity, err := a.orch.SignInWithLocalPasskey(r.Context(), orchestrator.PasskeyLogin{
				PasskeyCeremony: in.PasskeyCeremony, Open: a.localSignIn.cfg.Open, ExpectedSubject: in.session.Subject,
			})
			if err != nil {
				a.writePasskeyError(w, err)
				return
			}
			now := a.localSignIn.now()
			signIn := auth.SignIn{Subject: identity.Subject, TenantID: in.TenantID, Roles: identity.Roles, AuthTime: now,
				Source: "local", LocalPolicyID: in.PolicyID, LocalCredentialRevision: identity.CredentialRevision, LocalPasskeyID: identity.RegistrationID}
			if err := a.issueLocalSessionForCredential(w, r, signIn, false); err != nil {
				a.writeError(w, err)
				return
			}
		}
		a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "ok"})
	}
}

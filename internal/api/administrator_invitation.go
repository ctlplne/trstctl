// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func (a *API) allowAdministratorInvitation(w http.ResponseWriter, r *http.Request, family string) bool {
	w.Header().Set("Cache-Control", "no-store")
	if !a.requireSameOriginJSON(w, r) || !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{Family: family, SourceOnly: true}) {
		return false
	}
	if hasTokenAuthHeader(r) {
		a.writeProblem(w, problem.New(http.StatusForbidden, "use the local browser sign-in"))
		return false
	}
	if !idempotencyKeyOK(r.Header.Get("Idempotency-Key")) {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "supply an Idempotency-Key for this request"))
		return false
	}
	if a.localSignIn.failed || len(a.localSignIn.cfg.DeviceKey) < 32 {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "administrator invitations are temporarily unavailable"))
		return false
	}
	return true
}

func (a *API) issueAdministratorInvitation(w http.ResponseWriter, r *http.Request) {
	if !a.allowAdministratorInvitation(w, r, "invitation_issue") || !a.enforceCSRFAnyMethod(w, r) {
		return
	}
	sess, ok := a.sessionFrom(r)
	now := a.localSignIn.now()
	if !ok || sess.Source != "local" || sess.AuthTime <= 0 || time.Unix(sess.AuthTime, 0).After(now.Add(time.Minute)) || !now.Before(time.Unix(sess.AuthTime, 0).Add(localStepUpWindow)) {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "sign in again as a local administrator before inviting someone"))
		return
	}
	var req struct {
		Username string `json:"username"`
	}
	if err := decodeJSONWithLimitOptions(r, &req, 2048, true); err != nil {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "enter the new administrator's user name"))
		return
	}
	subject, ok := localUsername(req.Username)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "enter a valid local user name"))
		return
	}
	grant, err := a.orch.IssueAdministratorInvitation(r.Context(), orchestrator.IssueAdministratorInvitationInput{
		Tenant: sess.TenantID, Issuer: sess.Subject, Subject: subject, IdempotencyKey: r.Header.Get("Idempotency-Key"), SessionHash: crypto.SHA256Hex([]byte(sess.ID)),
		SessionRegistrationID: sess.LocalPasskeyID, PolicyID: sess.LocalPolicyID, FreshUntil: time.Unix(sess.AuthTime, 0).Add(localStepUpWindow), LinkKey: a.localSignIn.cfg.DeviceKey,
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvitationUnavailable), errors.Is(err, store.ErrLocalSigninDisabled), errors.Is(err, store.ErrPasskeyChallengeUnavailable):
			a.writeProblem(w, problem.New(http.StatusForbidden, "this account cannot issue that invitation; check the user name and sign in again"))
		default:
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "the invitation could not be issued"))
		}
		return
	}
	defer secret.Wipe(grant.Code)
	// The token alphabet is base64url without padding. Keep the one response
	// copy in a wipeable byte slice rather than converting it to a Go string.
	code := make(json.RawMessage, 0, len(grant.Code)+2)
	code = append(code, '"')
	code = append(code, grant.Code...)
	code = append(code, '"')
	defer secret.Wipe(code)
	a.writeJSON(w, http.StatusOK, struct {
		ID        string          `json:"invitation_id"`
		Username  string          `json:"username"`
		Code      json.RawMessage `json:"code"`
		ExpiresAt time.Time       `json:"expires_at"`
	}{grant.ID, subject, code, grant.ExpiresAt})
}

func (a *API) acceptAdministratorInvitation(w http.ResponseWriter, r *http.Request) {
	const family = "invitation_accept"
	if !a.allowAdministratorInvitation(w, r, family) {
		return
	}
	var req struct {
		ID         string      `json:"invitation_id"`
		Username   string      `json:"username"`
		Code       localSecret `json:"code"`
		Passphrase localSecret `json:"passphrase"`
	}
	defer func() { req.Code.wipe(); req.Passphrase.wipe() }()
	if err := decodeLDAPAuthBody(w, r, &req); err != nil {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "invalid invitation request"))
		return
	}
	refuse := func() {
		if a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{Family: family, GlobalOnly: true}) {
			a.writeProblem(w, problem.New(http.StatusUnauthorized, "this invitation is unavailable; ask your administrator for a new link"))
		}
	}
	subject, ok := localUsername(req.Username)
	id, err := guuid.Parse(req.ID)
	if !ok || err != nil || id == guuid.Nil || id.String() != req.ID || len(req.Code) != 43 {
		refuse()
		return
	}
	if err := checkPassphrase(req.Passphrase, subject); err != nil {
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, err.Error()))
		return
	}
	ctx := r.Context()
	tenant, found, err := a.store.LocalSignInTenant(ctx)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "local sign-in is temporarily unavailable"))
		return
	}
	if !found {
		refuse()
		return
	}
	digest := firstrun.AdministratorAcceptanceDigest(a.localSignIn.cfg.DeviceKey, tenant, req.ID, subject, r.Header.Get("Idempotency-Key"), req.Passphrase)
	defer secret.Wipe(digest)
	retry, err := a.store.CheckAdministratorInvitation(ctx, tenant, privacy.SubjectRef(tenant, subject), req.ID, crypto.SHA256Sum(req.Code), digest)
	if errors.Is(err, store.ErrInvitationUnavailable) {
		refuse()
		return
	}
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "the invitation could not be checked"))
		return
	}
	if !retry {
		prepared, busy, err := a.hashAndSealPassphraseForEvent(ctx, tenant, subject, req.Passphrase, projections.InvitationCredentialFormat, req.ID)
		if busy {
			a.writeHashBusy(w)
			return
		}
		if err != nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "the new credential could not be protected"))
			return
		}
		err = a.orch.AcceptAdministratorInvitation(ctx, orchestrator.AcceptAdministratorInvitationInput{Tenant: tenant, Subject: subject, ID: req.ID, Code: req.Code, AcceptanceDigest: digest, SealedHash: prepared.SealedHash})
		if errors.Is(err, store.ErrInvitationUnavailable) {
			refuse()
			return
		}
		if err != nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "the invitation could not be accepted"))
			return
		}
	}
	a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "accepted"})
}

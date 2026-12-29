// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"time"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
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
	if ok && sess.Source != "local" && a.sessionIsOfAnotherOrganization(r, sess.TenantID) {
		a.writeProblem(w, problem.New(http.StatusForbidden, OtherOrganizationSignInAdvice))
		return
	}
	if !ok || sess.Source != "local" || sess.AuthTime <= 0 || time.Unix(sess.AuthTime, 0).After(now.Add(time.Minute)) || !now.Before(time.Unix(sess.AuthTime, 0).Add(localStepUpWindow)) {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "sign in again as a local administrator before inviting someone"))
		return
	}
	var req struct {
		Username string          `json:"username"`
		Role     json.RawMessage `json:"role"`
		Email    string          `json:"email"`
		// Reason says why, where a second person decides the grant of the role.
		Reason string `json:"reason"`
	}
	if err := decodeJSONWithLimitOptions(r, &req, 2048, true); err != nil {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "enter the new user name and role"))
		return
	}
	subject, ok := localUsername(req.Username)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "enter a valid local user name"))
		return
	}
	// The old administrator-only form omitted role. An explicit blank,
	// null, unknown or machine role cannot select that legacy behavior.
	role := "admin"
	if req.Role != nil {
		role = ""
		if json.Unmarshal(req.Role, &role) != nil || !authz.LocalInvitationRole(role) && projections.ValidateTenantCustomRoleName(role) != nil {
			a.writeProblem(w, problem.New(http.StatusBadRequest, "choose a built-in local user role or one of this workspace's own roles"))
			return
		}
	}
	if !invitationEmailOK(req.Email) {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "enter one contact email address, such as person@example.com, or leave it out"))
		return
	}
	// An invitation gives its role, so it is decided as a role grant is.
	decided := events.ContextWithActor(r.Context(), events.Actor{Subject: sess.Subject})
	decided, err := a.decideRoleGrant(decided, sess.TenantID, sess.Subject, r.Header.Get("Idempotency-Key"), subject, nil, []string{role}, req.Reason)
	if err != nil {
		a.writeError(w, err)
		return
	}
	grant, err := a.orch.IssueAdministratorInvitation(decided, orchestrator.IssueAdministratorInvitationInput{
		Tenant: sess.TenantID, Issuer: sess.Subject, Subject: subject, Role: role, Email: req.Email, IdempotencyKey: r.Header.Get("Idempotency-Key"), SessionHash: crypto.SHA256Hex([]byte(sess.ID)),
		SessionRegistrationID: sess.LocalPasskeyID, PolicyID: sess.LocalPolicyID, FreshUntil: time.Unix(sess.AuthTime, 0).Add(localStepUpWindow), LinkKey: a.localSignIn.cfg.DeviceKey,
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvitationSubjectTaken):
			a.writeProblem(w, problem.New(http.StatusConflict, "that user name belongs to an existing member; offboard a former local account before inviting it again, and people who sign in through single sign-on or SCIM keep that sign-in"))
		case errors.Is(err, store.ErrInvitationRoleUnknown):
			a.writeProblem(w, problem.New(http.StatusBadRequest, "that role is not defined in this workspace; choose another one"))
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
		Role      string          `json:"role"`
		Email     string          `json:"email,omitempty"`
		Code      json.RawMessage `json:"code"`
		ExpiresAt time.Time       `json:"expires_at"`
		// Organization goes into the link where the tenant is not the installation's own.
		Organization string `json:"organization,omitempty"`
	}{grant.ID, subject, role, req.Email, code, grant.ExpiresAt, a.invitedOrganization(r, sess.TenantID)})
}

// sessionIsOfAnotherOrganization reports whether the session belongs to an
// organization other than the one that holds the local sign-in. A failed read
// answers false, so the caller keeps its ordinary refusal.
func (a *API) sessionIsOfAnotherOrganization(r *http.Request, tenantID string) bool {
	owner, found, err := a.store.LocalSignInTenant(r.Context())
	return err == nil && found && owner != tenantID
}

// invitationEmailOK accepts no address, or exactly one plain address.
func invitationEmailOK(email string) bool {
	if email == "" {
		return true
	}
	parsed, err := mail.ParseAddress(email)
	return err == nil && parsed.Address == email && len(email) <= 320
}

func (a *API) acceptAdministratorInvitation(w http.ResponseWriter, r *http.Request) {
	a.serveLocalInvitation(w, r, false)
}

// A recipient sees the actual grant before choosing a passphrase. This
// read receives no role from the browser and cannot consume the invitation.
func (a *API) previewLocalInvitation(w http.ResponseWriter, r *http.Request) {
	a.serveLocalInvitation(w, r, true)
}

func (a *API) serveLocalInvitation(w http.ResponseWriter, r *http.Request, preview bool) {
	const family = "invitation_accept"
	if !a.allowAdministratorInvitation(w, r, family) {
		return
	}
	var req struct {
		// Organization names the tenant of a link that its provider made.
		Organization string      `json:"organization"`
		ID           string      `json:"invitation_id"`
		Username     string      `json:"username"`
		Email        string      `json:"email"`
		Code         localSecret `json:"code"`
		Passphrase   localSecret `json:"passphrase"`
	}
	defer func() { req.Code.Wipe(); req.Passphrase.Wipe() }()
	if err := DecodeSignInBody(w, r, &req); err != nil {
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
	if !ok || err != nil || id == guuid.Nil || id.String() != req.ID || len(req.Code) != 43 || !invitationEmailOK(req.Email) {
		refuse()
		return
	}
	if preview && len(req.Passphrase) != 0 {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "preview requires only the invitation link"))
		return
	}
	if !preview {
		if err := checkPassphrase(req.Passphrase, subject); err != nil {
			a.writeError(w, errStatusFrom(http.StatusUnprocessableEntity, err))
			return
		}
	}
	ctx := r.Context()
	tenant, found, err := a.localAccountsTenant(ctx, req.Organization)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "local sign-in is temporarily unavailable"))
		return
	}
	if !found {
		refuse()
		return
	}
	var digest []byte
	if !preview {
		digest = firstrun.AdministratorAcceptanceDigest(a.localSignIn.cfg.DeviceKey, tenant, req.ID, subject, r.Header.Get("Idempotency-Key"), req.Passphrase)
		defer secret.Wipe(digest)
	}
	offer, err := a.store.CheckAdministratorInvitation(ctx, tenant, privacy.SubjectRef(tenant, subject), req.ID, req.Email, crypto.SHA256Sum(req.Code), digest)
	if errors.Is(err, store.ErrInvitationUnavailable) {
		refuse()
		return
	}
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "the invitation could not be checked"))
		return
	}
	if preview {
		a.writeJSON(w, http.StatusOK, struct {
			Role string `json:"role"`
			// The tenant's own role is described, since its name alone does not
			// say what the person accepts.
			Description string   `json:"description,omitempty"`
			Permissions []string `json:"permissions,omitempty"`
			Email       string   `json:"email,omitempty"`
		}{offer.Role, offer.Custom.Description, offer.Custom.Permissions, req.Email})
		return
	}
	if !offer.Retry {
		prepared, busy, err := a.hashAndSealPassphraseForEvent(ctx, tenant, subject, req.Passphrase, projections.InvitationCredentialFormat, req.ID)
		if busy {
			a.writeHashBusy(w)
			return
		}
		if err != nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "the new credential could not be protected"))
			return
		}
		err = a.orch.AcceptAdministratorInvitation(ctx, orchestrator.AcceptAdministratorInvitationInput{Tenant: tenant, Subject: subject, ID: req.ID, Email: req.Email, Code: req.Code, AcceptanceDigest: digest, SealedHash: prepared.SealedHash})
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

// invitedOrganization is tenantID when a link of this tenant has to name it.
func (a *API) invitedOrganization(r *http.Request, tenantID string) string {
	if a.sessionIsOfAnotherOrganization(r, tenantID) {
		return tenantID
	}
	return ""
}

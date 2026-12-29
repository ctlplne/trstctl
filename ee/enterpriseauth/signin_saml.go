// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
)

const (
	samlStateCookieName     = "trstctl_saml_state"
	samlRequestIDCookieName = "trstctl_saml_request_id"
	// samlReauthCookieName (A277-O1) marks an SP-initiated sign-in that must
	// be fresh: the instant it began, which the assertion's AuthnInstant must
	// not precede.
	samlReauthCookieName = "trstctl_saml_reauth"
	// maxSAMLResponseBytes bounds ACS form parsing. A SAML response is XML and
	// signature material; 2 MiB is generous for enterprise assertions while still
	// preventing unbounded reads on the public ACS endpoint.
	maxSAMLResponseBytes = 2 << 20

	samlLogoutStateCookieName     = "trstctl_saml_logout_state"
	samlLogoutRequestIDCookieName = "trstctl_saml_logout_request_id"
	samlLogoutBindingCookieName   = "trstctl_saml_logout_binding"
	samlLogoutBindingPurpose      = "tenant-saml-logout"
	// samlLogoutSlotCount bounds how many logout messages are verified at once.
	samlLogoutSlotCount = 8
	// samlLogoutReplayTTL outlives the verifier's IssueInstant window plus its
	// clock skew, so a request cannot be replayed after its record is gone.
	samlLogoutReplayTTL = 10 * time.Minute
)

// samlSignIn is tenant SAML sign-in and single logout.
type samlSignIn struct {
	base api.AuthConfig
	// loginRedirect creates an SP-initiated AuthnRequest redirect URL and returns
	// the generated request ID, so the ACS can correlate the signed response.
	loginRedirect func(relayState string) (redirectURL, requestID string, err error)
	// freshLoginRedirect is loginRedirect asking the IdP to authenticate the
	// person again (ForceAuthn), for a fresh sign-in (A277-O1).
	freshLoginRedirect func(relayState string) (redirectURL, requestID string, err error)
	// verify validates the ACS POST's SAMLResponse and returns claims in the
	// same shape as OIDC.
	verify        func(r *http.Request, possibleRequestIDs []string) (auth.Claims, error)
	resolveTenant func(auth.Claims) (tenantID string, roles []string, err error)
	// metadata returns the SP metadata document.
	metadata func() ([]byte, error)
	// singleLogout and the four hooks below serve SAML single logout (A78).
	// logoutRedirect builds the SP-initiated LogoutRequest redirect for a
	// SAML-born session and returns its request ID; verifyLogoutResponse checks
	// the IdP's answer against that ID; verifyLogoutRequest validates an
	// IdP-initiated LogoutRequest; logoutResponseRedirect answers it.
	singleLogout           bool
	logoutRedirect         func(nameID, sessionIndex, relayState string) (redirectURL, requestID string, err error)
	verifyLogoutResponse   func(r *http.Request, requestID string) error
	verifyLogoutRequest    func(r *http.Request) (auth.SAMLLogoutRequest, error)
	logoutResponseRedirect func(requestID, relayState string) (string, error)

	replay      *samlReplayCache
	logoutSlots chan struct{}
}

func (s *samlSignIn) way() api.SignInWay {
	way := api.SignInWay{Name: "saml", Base: s.base, Routes: s.routes}
	if s.singleLogout && s.logoutRedirect != nil {
		way.ProviderLogout = s.providerLogout
	}
	return way
}

func (s *samlSignIn) routes(h api.SignInHost) map[string]http.HandlerFunc {
	handle := func(serve func(api.SignInHost, http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { serve(h, w, r) }
	}
	routes := map[string]http.HandlerFunc{
		"GET /auth/saml/login": handle(s.login),
		"POST /auth/saml/acs":  handle(s.acs),
		// The artifact binding delivers an opaque SAMLart by redirect (A76);
		// the handler resolves it and refuses artifacts when the binding is off.
		"GET /auth/saml/acs":      handle(s.acs),
		"GET /auth/saml/metadata": handle(s.serveMetadata),
	}
	if s.singleLogout {
		routes["GET /auth/saml/slo"] = handle(s.slo)
		routes["POST /auth/saml/slo"] = handle(s.slo)
	}
	return routes
}

// login starts an SP-initiated SAML flow and redirects the browser to the IdP's
// SSO endpoint.
func (s *samlSignIn) login(h api.SignInHost, w http.ResponseWriter, r *http.Request) {
	if s.loginRedirect == nil {
		h.Problem(w, problem.New(http.StatusServiceUnavailable, "SAML login is not configured"))
		return
	}
	if !h.Allow(w, r) {
		return
	}
	state, err := auth.RandomState()
	if err != nil {
		h.Error(w, err)
		return
	}
	// A277-O1: reauth=1 asks the IdP to authenticate the person again
	// (ForceAuthn); the ACS proves it from the assertion's AuthnInstant.
	reauth := r.URL.Query().Get("reauth") == "1"
	redirect := s.loginRedirect
	if reauth {
		if s.freshLoginRedirect == nil {
			h.Problem(w, problem.New(http.StatusServiceUnavailable, "a fresh SAML sign-in is not configured"))
			return
		}
		redirect = s.freshLoginRedirect
	}
	redirectURL, requestID, err := redirect(state)
	if err != nil {
		h.Refuse(w, http.StatusBadGateway, "SAML AuthnRequest failed")
		return
	}
	if err := setSAMLReturnCookies(h, w, r, state, requestID); err != nil {
		h.Refuse(w, http.StatusInternalServerError, "SAML return context could not be created")
		return
	}
	h.SetProviderPostCookie(w, samlStateCookieName, state)
	h.SetProviderPostCookie(w, samlRequestIDCookieName, requestID)
	if reauth {
		// It comes back with the IdP's cross-site post, like the state it belongs to.
		h.SetProviderPostCookie(w, samlReauthCookieName, strconv.FormatInt(time.Now().Unix(), 10))
	} else {
		h.ClearCookie(w, samlReauthCookieName)
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// acs completes both SP-initiated and IdP-initiated SAML POST-binding login,
// then mints the normal browser session.
func (s *samlSignIn) acs(h api.SignInHost, w http.ResponseWriter, r *http.Request) {
	if s.verify == nil {
		h.Problem(w, problem.New(http.StatusServiceUnavailable, "SAML login is not configured"))
		return
	}
	if !h.Allow(w, r) {
		return
	}
	// M0029: the POST binding is always a urlencoded form, so any other body
	// type (a cross-site text/plain form) is refused before it is parsed.
	if r.Method == http.MethodPost && !isSAMLFormContentType(r.Header.Get("Content-Type")) {
		h.Refuse(w, http.StatusBadRequest, "invalid SAML response")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLResponseBytes)
	if err := r.ParseForm(); err != nil {
		h.Refuse(w, http.StatusBadRequest, "invalid SAML response")
		return
	}
	var possibleRequestIDs []string
	var returnTo string
	clearCookies := []string{samlReturnCookie0, samlReturnCookie1}
	if relayState := r.Form.Get("RelayState"); relayState != "" {
		// The cookies stay: another site can post here with any state, and must not
		// end a sign-in that this browser has under way.
		refuse := func(detail string, cause error) {
			h.RefuseBrowser(w, r, "saml", http.StatusBadRequest, detail, cause, "sign_in_refused", "")
		}
		stateCookie, err := r.Cookie(samlStateCookieName)
		if err != nil || stateCookie.Value == "" || stateCookie.Value != relayState {
			refuse("invalid SAML state", errors.New("this browser started no sign-in, took too long, or started another one since"))
			return
		}
		requestIDCookie, err := r.Cookie(samlRequestIDCookieName)
		if err != nil || requestIDCookie.Value == "" {
			refuse("missing SAML request ID", nil)
			return
		}
		possibleRequestIDs = []string{requestIDCookie.Value}
		returnTo, err = samlReturnPath(h, r, relayState, requestIDCookie.Value)
		if err != nil {
			refuse("invalid or expired SAML return context; restart sign-in", err)
			return
		}
		clearCookies = append(clearCookies, samlStateCookieName, samlRequestIDCookieName, samlReauthCookieName)
	}
	refused := func(detail string, cause error) {
		h.RefuseBrowser(w, r, "saml", http.StatusUnauthorized, detail, cause, "sign_in_refused", returnTo, clearCookies...)
	}
	claims, err := s.verify(r, possibleRequestIDs)
	if err != nil {
		refused("SAML response verification failed", err)
		return
	}
	// C0292: a verified response is accepted once. The replay window is the
	// verifier's freshness bound, so a second post of the same bytes is refused.
	if !s.replay.firstUse(r.Form.Get("SAMLResponse"), time.Now()) {
		refused("SAML response verification failed", errors.New("this SAML response was already used"))
		return
	}
	// A277-O1: a fresh sign-in must be one. An IdP that reused its session
	// (an AuthnInstant before this sign-in began, or none) did not
	// authenticate the person again, so no session is minted and the old one
	// stays as it was. One minute allows for the IdP's clock.
	if started, fresh := samlReauthStarted(r, possibleRequestIDs); fresh &&
		(claims.AuthTime == 0 || claims.AuthTime < started.Add(-time.Minute).Unix()) {
		refuseStaleSignIn(h, w, r, returnTo, clearCookies)
		return
	}
	tenantID, roles, err := h.ResolveTenant(claims, s.resolveTenant)
	if err != nil {
		h.RefuseBrowser(w, r, "saml", http.StatusForbidden, "no tenant for this user", err, "tenant_access_not_configured", returnTo, clearCookies...)
		return
	}
	// C0292: the same response is also refused by every replica and after a
	// restart, through the tenant's single-use record.
	if first, err := s.firstResponse(r.Context(), h, tenantID, r.Form.Get("SAMLResponse")); err != nil {
		h.Error(w, err)
		return
	} else if !first {
		refused("SAML response verification failed", errors.New("this SAML response was already used"))
		return
	}
	// C0292: the assertion ID is single-use too, so a re-wrapped copy of a
	// used assertion (different bytes, same signed assertion) is refused.
	if claims.SAMLAssertionID != "" {
		if first, err := s.firstAssertion(r.Context(), h, tenantID, claims); err != nil {
			h.Error(w, err)
			return
		} else if !first {
			refused("SAML response verification failed", errors.New("this SAML assertion was already used"))
			return
		}
	}
	h.IssueSession(w, r, api.BrowserSignIn{Claims: claims, TenantID: tenantID, Roles: roles, ReturnTo: returnTo,
		SAML:         &auth.SAMLSessionBinding{Issuer: claims.Issuer, NameID: claims.SAMLNameID, SessionIndex: claims.SAMLSessionIndex},
		ClearCookies: clearCookies})
}

// refuseStaleSignIn answers a fresh sign-in that the IdP did not perform.
func refuseStaleSignIn(h api.SignInHost, w http.ResponseWriter, r *http.Request, returnTo string, clearCookies []string) {
	for _, name := range clearCookies {
		h.ClearCookie(w, name)
	}
	if api.PrefersLoginRecoveryPage(r) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		recovery := "/login?reauth=1&error=reauthentication_not_proven"
		if returnTo != "" {
			recovery += "&return_to=" + url.QueryEscape(returnTo)
		}
		http.Redirect(w, r, recovery, http.StatusSeeOther)
		return
	}
	h.Problem(w, problem.New(http.StatusUnauthorized, "the identity provider did not sign you in again; a fresh sign-in is required").
		WithExtension("error", "insufficient_user_authentication"))
}

// samlReauthStarted is when an SP-initiated fresh sign-in began (A277-O1);
// only a response correlated to that sign-in's own request carries it.
func samlReauthStarted(r *http.Request, possibleRequestIDs []string) (time.Time, bool) {
	if len(possibleRequestIDs) == 0 {
		return time.Time{}, false
	}
	cookie, err := r.Cookie(samlReauthCookieName)
	if err != nil || cookie.Value == "" {
		return time.Time{}, false
	}
	at, err := strconv.ParseInt(cookie.Value, 10, 64)
	if err != nil || at <= 0 {
		// A damaged marker still asked for a fresh sign-in: prove it from now.
		return time.Now(), true
	}
	return time.Unix(at, 0), true
}

func (s *samlSignIn) serveMetadata(h api.SignInHost, w http.ResponseWriter, _ *http.Request) {
	if s.metadata == nil {
		h.Problem(w, problem.New(http.StatusServiceUnavailable, "SAML metadata is not configured"))
		return
	}
	data, err := s.metadata()
	if err != nil {
		h.Error(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(data)
}

// isSAMLFormContentType reports whether a SAML ACS POST is declared as a
// urlencoded form, the only encoding the POST binding uses.
func isSAMLFormContentType(v string) bool {
	mediaType, _, err := mime.ParseMediaType(v)
	return err == nil && mediaType == "application/x-www-form-urlencoded"
}

// providerLogout sends a SAML-born session on to the IdP's single logout (A78).
// The IdP's LogoutResponse lands on /auth/saml/slo.
func (s *samlSignIn) providerLogout(h api.SignInHost, w http.ResponseWriter, session auth.Session) (string, error) {
	if session.SAMLNameID == "" {
		return "", nil
	}
	relayState, err := auth.RandomState()
	if err != nil {
		return "", err
	}
	logoutURL, requestID, err := s.logoutRedirect(session.SAMLNameID, session.SAMLSessionIndex, relayState)
	if err != nil {
		return "", api.SignInError(http.StatusBadGateway, "SAML logout request could not be built; the local session is signed out")
	}
	binding, err := h.Sessions().SealLoginReturn(samlLogoutBindingPurpose, relayState, requestID, "/")
	if err != nil {
		return "", api.SignInError(http.StatusBadGateway, "SAML logout context could not be issued; the local session is signed out")
	}
	h.SetProviderPostCookie(w, samlLogoutStateCookieName, relayState)
	h.SetProviderPostCookie(w, samlLogoutRequestIDCookieName, requestID)
	h.SetProviderPostCookie(w, samlLogoutBindingCookieName, binding)
	return logoutURL, nil
}

// slo is the SP's single logout service (A78). A SAMLResponse answers this
// browser's own sign-out (SP-initiated); a SAMLRequest is the IdP ending the
// user's sessions (IdP-initiated).
func (s *samlSignIn) slo(h api.SignInHost, w http.ResponseWriter, r *http.Request) {
	if !s.singleLogout || s.verifyLogoutResponse == nil || s.verifyLogoutRequest == nil {
		h.Problem(w, problem.New(http.StatusNotFound, "SAML single logout is not configured"))
		return
	}
	if len(r.URL.RawQuery) > 384<<10 {
		h.Refuse(w, http.StatusRequestEntityTooLarge, "SAML logout query is too large")
		return
	}
	if !h.Allow(w, r) {
		return
	}
	select {
	case s.logoutSlots <- struct{}{}:
		defer func() { <-s.logoutSlots }()
	default:
		h.RateLimited(w, time.Second)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLResponseBytes)
	if err := r.ParseForm(); err != nil {
		h.Refuse(w, http.StatusBadRequest, "invalid SAML logout message")
		return
	}
	switch {
	case r.Form.Get("SAMLResponse") != "":
		s.finishSignOut(h, w, r)
	case r.Form.Get("SAMLRequest") != "":
		s.signOutAtIdPRequest(h, w, r)
	default:
		h.Refuse(w, http.StatusBadRequest, "the SAML logout message carries neither SAMLRequest nor SAMLResponse")
	}
}

// finishSignOut accepts the IdP's answer to a sign-out this browser started,
// and then the browser lands on the login page.
func (s *samlSignIn) finishSignOut(h api.SignInHost, w http.ResponseWriter, r *http.Request) {
	const notOurs = "SAML logout response does not belong to a sign-out this browser started"
	stateCookie, err := r.Cookie(samlLogoutStateCookieName)
	requestCookie, reqErr := r.Cookie(samlLogoutRequestIDCookieName)
	bindingCookie, bindingErr := r.Cookie(samlLogoutBindingCookieName)
	sessions := h.Sessions()
	if err != nil || reqErr != nil || bindingErr != nil || sessions == nil ||
		stateCookie.Value == "" || requestCookie.Value == "" || stateCookie.Value != r.Form.Get("RelayState") {
		h.Refuse(w, http.StatusBadRequest, notOurs)
		return
	}
	if destination, err := sessions.OpenLoginReturn(samlLogoutBindingPurpose,
		stateCookie.Value, requestCookie.Value, bindingCookie.Value); err != nil || destination != "/" {
		h.Refuse(w, http.StatusBadRequest, notOurs)
		return
	}
	if err := s.verifyLogoutResponse(r, requestCookie.Value); err != nil {
		h.Refuse(w, http.StatusUnauthorized, "SAML logout response verification failed")
		return
	}
	h.ClearCookie(w, samlLogoutStateCookieName)
	h.ClearCookie(w, samlLogoutRequestIDCookieName)
	h.ClearCookie(w, samlLogoutBindingCookieName)
	h.ClearSessionCookies(w)
	http.Redirect(w, r, h.LoginRedirect(), http.StatusFound)
}

// signOutAtIdPRequest verifies the IdP's LogoutRequest against its metadata,
// revokes every session of that NameID and answers with a LogoutResponse.
func (s *samlSignIn) signOutAtIdPRequest(h api.SignInHost, w http.ResponseWriter, r *http.Request) {
	logout, err := s.verifyLogoutRequest(r)
	if err != nil {
		h.Refuse(w, http.StatusUnauthorized, "SAML logout request verification failed")
		return
	}
	const unconfirmed = "session revocation is not confirmed; the identity provider may retry"
	sessions := h.Sessions()
	// C0216: a LogoutRequest carries the NameID and nothing else, so the
	// sessions are found by the IdP and NameID the sign-in recorded, in
	// whichever tenant and under whichever subject the sign-in mapped to.
	var located auth.SAMLLogoutOutcome
	if sessions != nil {
		located, err = sessions.RevokeSAMLBindingContext(r.Context(), logout.Issuer, logout.NameID, logout.SessionIndex, logout.IssueInstant)
		if err != nil {
			h.Refuse(w, http.StatusServiceUnavailable, unconfirmed)
			return
		}
	}
	// Sessions from before that record are found the earlier way: by the
	// tenant the NameID alone maps to.
	tenantID, _, mapErr := h.ResolveTenant(auth.Claims{Subject: logout.NameID, Issuer: logout.Issuer, SAMLNameID: logout.NameID}, s.resolveTenant)
	if mapErr != nil && located.Known == 0 {
		// Nothing here is known by that name: the IdP is not told Success.
		h.Problem(w, problem.New(http.StatusForbidden, "the SAML logout request names a user with no session on record and no tenant; nothing was signed out"))
		return
	}
	if mapErr != nil {
		tenantID = located.Tenants[0]
	}
	if sessions != nil && mapErr == nil {
		// M0042: only sessions that existed when the IdP issued the request
		// end, so a replay cannot sign out a later sign-in.
		if err := sessions.RevokeSubjectCreatedBeforeContext(r.Context(), tenantID, logout.NameID, logout.SessionIndex, logout.IssueInstant); err != nil {
			h.Refuse(w, http.StatusServiceUnavailable, unconfirmed)
			return
		}
	}
	// M0042: a request ID is honored once. The record follows the
	// revocation, which is idempotent, so an IdP retry after a failed
	// revocation is not mistaken for a replay.
	first, err := s.firstLogoutRequest(r.Context(), h, tenantID, logout)
	if err != nil {
		h.Refuse(w, http.StatusServiceUnavailable, "SAML logout request could not be recorded; the identity provider may retry")
		return
	}
	if !first {
		h.Refuse(w, http.StatusBadRequest, "SAML logout request was already processed")
		return
	}
	if s.logoutResponseRedirect == nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	responseURL, err := s.logoutResponseRedirect(logout.ID, r.Form.Get("RelayState"))
	if err != nil {
		h.Refuse(w, http.StatusBadGateway, "the sessions are signed out but the SAML logout response could not be built")
		return
	}
	h.ClearSessionCookies(w)
	http.Redirect(w, r, responseURL, http.StatusFound)
}

// firstResponse records the digest of a verified SAML response per tenant and
// reports whether it had not been used. The record lives as long as the
// in-process cache's window and is shared by replicas and kept across
// restarts; without a store the per-process cache is the only guard.
func (s *samlSignIn) firstResponse(ctx context.Context, h api.SignInHost, tenantID, response string) (bool, error) {
	if response == "" {
		return true, nil
	}
	first, recorded, err := h.FirstUse(ctx, tenantID, "saml-acs", crypto.SHA256Hex([]byte(response)), samlReplayTTL)
	return first || (!recorded && err == nil), err
}

// firstAssertion records the assertion ID per tenant and IdP and reports
// whether it had not been used (C0292).
func (s *samlSignIn) firstAssertion(ctx context.Context, h api.SignInHost, tenantID string, claims auth.Claims) (bool, error) {
	key := crypto.SHA256Hex([]byte(claims.Issuer + "\x00" + claims.SAMLAssertionID))
	first, recorded, err := h.FirstUse(ctx, tenantID, "saml-assertion", key, samlReplayTTL)
	if !recorded && err == nil {
		return s.replay.firstUse("saml-assertion\x00"+tenantID+"\x00"+key, time.Now()), nil
	}
	return first, err
}

// firstLogoutRequest records the request's ID per tenant and IdP and reports
// whether it had not been seen. It is durable when the API has a store (shared
// by replicas, kept across restarts) and per process otherwise.
func (s *samlSignIn) firstLogoutRequest(ctx context.Context, h api.SignInHost, tenantID string, logout auth.SAMLLogoutRequest) (bool, error) {
	if logout.ID == "" {
		return true, nil
	}
	key := crypto.SHA256Hex([]byte(logout.Issuer + "\x00" + logout.ID))
	first, recorded, err := h.FirstUse(ctx, tenantID, "saml-logout", key, samlLogoutReplayTTL)
	if !recorded && err == nil {
		return s.replay.firstUse("saml-logout\x00"+tenantID+"\x00"+key, time.Now()), nil
	}
	return first, err
}

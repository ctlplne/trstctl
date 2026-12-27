// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/store"
)

// Cookie names for the browser SSO login + session flow.
const (
	sessionCookieName       = "__Host-trstctl_session"
	devSessionCookieName    = "trstctl_session"
	preLoginCookieName      = "trstctl_oidc_prelogin"
	stateCookieName         = "trstctl_oidc_state"
	nonceCookieName         = "trstctl_oidc_nonce"
	pkceCookieName          = "trstctl_oidc_pkce"
	samlStateCookieName     = "trstctl_saml_state"
	samlRequestIDCookieName = "trstctl_saml_request_id"
	// samlReauthCookieName (A277-O1) marks an SP-initiated sign-in that must
	// be fresh: the instant it began, which the assertion's AuthnInstant must
	// not precede.
	samlReauthCookieName = "trstctl_saml_reauth"
	// csrfCookieName carries the double-submit CSRF token. Unlike the session
	// cookie it is NOT HttpOnly: the SPA reads it and echoes it in the
	// X-CSRF-Token header on every mutating request, which a cross-site attacker
	// cannot do (they can ride the cookie but cannot read it to set the header).
	csrfCookieName = "trstctl_csrf"
	// csrfHeaderName is the header the SPA echoes the CSRF token in.
	csrfHeaderName = "X-CSRF-Token"
	// maxSAMLResponseBytes bounds ACS form parsing. A SAML response is XML and
	// signature material; 2 MiB is generous for enterprise assertions while still
	// preventing unbounded reads on the public ACS endpoint.
	maxSAMLResponseBytes = 2 << 20
	// maxLDAPLoginBytes bounds the public username/password login body.
	maxLDAPLoginBytes = 16 << 10
)

// AuthTenantMapping is the non-secret part of an OIDC tenant mapping published
// by the access-admin status route.
type AuthTenantMapping struct {
	Subject  string   `json:"subject,omitempty"`
	Claim    string   `json:"claim,omitempty"`
	Group    string   `json:"group,omitempty"`
	TenantID string   `json:"tenant_id"`
	Roles    []string `json:"roles,omitempty"`
}

// AuthConfig configures the browser OIDC login and session bridge the web UI
// uses (F12). The OIDC machinery itself is S3.6's: the code exchange and
// id_token verification are seams so production wires the real provider while
// tests inject fakes.
type AuthConfig struct {
	// LoginSources are the browser login sources enabled in this deployment
	// (auth.LoginSource values). A member record bound to one of them refuses
	// a sign-in from another; a record bound to a source that is no longer
	// enabled moves to the source that signs in (C0065). Empty means the set
	// is unknown, and every bound source is treated as still enabled.
	LoginSources []string
	OIDCEnabled  bool
	Issuer       string // provider issuer expected in id_token and, when advertised, callback iss
	ClientID     string
	RedirectURI  string // this server's /auth/callback URL, registered with the provider
	// OIDCEndpoints returns the provider's authorization endpoint, and whether the
	// provider names itself in the callback. RFC 9207 then requires the callback's
	// iss query parameter to be present and equal to Issuer before the code is
	// exchanged.
	OIDCEndpoints func(context.Context) (authorization string, issParameter bool, err error)
	// DefaultTenant / DefaultRoles are the LEGACY single-tenant fallback. They are no
	// longer applied directly at session issue — the per-user → tenant mapping
	// (ResolveTenant) is authoritative (TENANT-004). They remain so a deployment that
	// has not configured mappings can still opt into a single-tenant default through
	// the mapper (auth.TenantMapper{AllowDefault:true, DefaultTenant:...}); the served
	// composition passes them through the mapper, never around it.
	DefaultTenant      string   // legacy single-tenant fallback (only via TenantMapper.AllowDefault)
	DefaultRoles       []string // default RBAC roles when a mapping names none
	TenantClaim        string
	GroupsClaim        string
	Scopes             []string // asked for besides openid, email and profile
	ClaimIsTenant      bool
	TenantMappings     []AuthTenantMapping
	AllowDefaultTenant bool
	// Exchange swaps an authorization code and matching PKCE verifier for an
	// id_token at the provider.
	Exchange func(ctx context.Context, code, pkceVerifier string) (idToken string, err error)
	// VerifyIDToken validates an id_token against the expected nonce and returns
	// its claims (production: auth.OIDCVerifier.Verify).
	VerifyIDToken func(idToken, nonce string) (auth.Claims, error)
	// ResolveTenant maps a verified user's claims to the tenant its session is scoped
	// to and the RBAC roles it holds (TENANT-004 / RED-004). It REPLACES the single
	// DefaultTenant collapse: each authenticated subject/claim/group is mapped to its
	// real tenant, and a user that maps to no tenant is rejected (the served login
	// fails closed rather than minting a session in a fallback tenant). Production
	// wires auth.TenantMapper.ResolveTenant; a returned auth.ErrNoTenant becomes a 403.
	// When nil, the login fails closed (no tenant can be resolved) — the composition
	// always sets it when OIDC is enabled.
	ResolveTenant func(auth.Claims) (tenantID string, roles []string, err error)
	// PreLoginTTL bounds the server-side OIDC pre-login row that stores state,
	// nonce, PKCE verifier, and the browser binding. Zero uses a 10-minute default.
	PreLoginTTL time.Duration
	// DisablePreLoginUserAgentBinding / DisablePreLoginIPBinding are compatibility
	// escape hatches for deployments with rewriting proxies or unstable source IPs.
	// They default to false: callback User-Agent and IP must match the login request.
	DisablePreLoginUserAgentBinding bool
	DisablePreLoginIPBinding        bool
	// RecordPreLoginMismatch records a non-secret event/audit signal when the
	// callback fails the UA/IP binding check. It is optional; the request still fails.
	RecordPreLoginMismatch func(ctx context.Context, reason string)
	// VerifyOIDCLogoutToken validates an OIDC Back-Channel Logout logout_token and
	// enforces JTI replay protection.
	VerifyOIDCLogoutToken func(raw string) (auth.LogoutTokenClaims, error)
	// ReleaseOIDCLogoutJTI returns a verified JTI to the replay fence when the
	// session-store authority removal fails. It must be paired with the verifier.
	ReleaseOIDCLogoutJTI func(jti string)

	SAMLEnabled bool
	// SAMLLoginRedirect creates an SP-initiated AuthnRequest redirect URL and returns
	// the generated request ID, so the ACS can correlate the signed response.
	SAMLLoginRedirect func(relayState string) (redirectURL string, requestID string, err error)
	// SAMLFreshLoginRedirect is SAMLLoginRedirect asking the IdP to
	// authenticate the person again (ForceAuthn), for a fresh sign-in (A277-O1).
	SAMLFreshLoginRedirect func(relayState string) (redirectURL string, requestID string, err error)
	// VerifySAMLResponse validates the ACS POST's SAMLResponse and returns claims in
	// the same shape as OIDC. Production wires enterpriseauth.SAMLVerifier.Verify.
	VerifySAMLResponse func(r *http.Request, possibleRequestIDs []string) (auth.Claims, error)
	// ResolveSAMLTenant maps SAML claims to the tenant/roles for the browser session.
	ResolveSAMLTenant func(auth.Claims) (tenantID string, roles []string, err error)
	// SAMLMetadata returns the SP metadata document served at /auth/saml/metadata.
	SAMLMetadata func() ([]byte, error)
	// SAMLSingleLogout and the four hooks below serve SAML single logout (A78).
	// SAMLLogoutRedirect builds the SP-initiated LogoutRequest redirect for a
	// SAML-born session and returns its request ID; VerifySAMLLogoutResponse
	// checks the IdP's answer against that ID; VerifySAMLLogoutRequest validates
	// an IdP-initiated LogoutRequest; SAMLLogoutResponseRedirect answers it.
	SAMLSingleLogout           bool
	SAMLLogoutRedirect         func(nameID, sessionIndex, relayState string) (redirectURL, requestID string, err error)
	VerifySAMLLogoutResponse   func(r *http.Request, requestID string) error
	VerifySAMLLogoutRequest    func(r *http.Request) (auth.SAMLLogoutRequest, error)
	SAMLLogoutResponseRedirect func(requestID, relayState string) (string, error)

	// KerberosEnabled and KerberosLogin serve Kerberos/GSSAPI browser login
	// (A79). KerberosLogin wraps a continuation in the SPNEGO negotiation: the
	// returned handler challenges with Negotiate, verifies the ticket behind
	// the cryptography boundary, and calls next with the verified claims.
	// Production wires enterpriseauth.KerberosVerifier.
	KerberosEnabled       bool
	KerberosLogin         func(next func(http.ResponseWriter, *http.Request, auth.Claims)) http.Handler
	ResolveKerberosTenant func(auth.Claims) (tenantID string, roles []string, err error)
	// NTLMEnabled and NTLMLogin serve NTLM browser login through a
	// domain-joined helper (A80), with the same continuation shape as Kerberos.
	NTLMEnabled       bool
	NTLMLogin         func(next func(http.ResponseWriter, *http.Request, auth.Claims)) http.Handler
	ResolveNTLMTenant func(auth.Claims) (tenantID string, roles []string, err error)

	LDAPEnabled bool
	// VerifyLDAPLogin binds the supplied directory credentials and returns normalized
	// claims with directory groups. Production wires enterpriseauth.LDAPVerifier.Verify.
	VerifyLDAPLogin func(ctx context.Context, username string, password []byte) (auth.Claims, error)
	// ResolveLDAPTenant maps LDAP claims/groups to the tenant/roles for the browser
	// session.
	ResolveLDAPTenant func(auth.Claims) (tenantID string, roles []string, err error)
	// ChangeLDAPPassword serves POST /auth/ldap/password (A81): it proves the
	// current password and changes it in the directory. A directory refusal of
	// the new password is a *PasswordRefusedError; a wrong current password is
	// any other error. Nil leaves the route unmounted.
	ChangeLDAPPassword func(ctx context.Context, username string, current, next []byte) error

	Sessions      *auth.SessionIssuer
	LoginRedirect string // where to send the browser after login (default "/")
	Secure        bool   // set the Secure flag on cookies (true behind TLS)
}

type meResponse struct {
	LocalReauthentication  bool     `json:"local_reauthentication,omitempty"`
	CanInviteAdministrator bool     `json:"can_invite_administrator,omitempty"`
	PasskeyEnrollment      string   `json:"passkey_enrollment,omitempty"`
	Subject                string   `json:"subject"`
	TenantID               string   `json:"tenant_id"`
	Email                  string   `json:"email,omitempty"`
	Roles                  []string `json:"roles,omitempty"`
	Permissions            []string `json:"permissions,omitempty"`
	Locale                 string   `json:"locale,omitempty"`
	TimeZone               string   `json:"time_zone,omitempty"`
	// SignedInAt (A277-O1) is when the person last authenticated, as the
	// sign-in proved it; absent when the sign-in path cannot say.
	SignedInAt *time.Time `json:"signed_in_at,omitempty"`
	// ProviderWork is set in a provider's work session: whose workspace this is and until when.
	ProviderWork *providerWorkBanner `json:"provider_work,omitempty"`
}

type providerWorkBanner struct {
	Workspace string    `json:"workspace"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
}

type authMethodsResponse struct {
	OIDC     bool `json:"oidc"`
	SAML     bool `json:"saml"`
	LDAP     bool `json:"ldap"`
	Kerberos bool `json:"kerberos"`
	NTLM     bool `json:"ntlm"`
	// LDAPPasswordChange says the self-service password change route is
	// mounted (A81), so the console can offer it.
	LDAPPasswordChange bool `json:"ldap_password_change"`
	ProviderPlane      bool `json:"provider_plane"`
	// LocalSetup says the install is unclaimed and its first administrator can
	// set up with the one-time link, so the console can say so.
	LocalSetup bool `json:"local_setup"`
	// Local says a local passphrase sign-in exists on this install (the first
	// administrator has claimed it), so the console can offer the form.
	Local        bool `json:"local"`
	LocalPasskey bool `json:"local_passkey,omitempty"`
}

// authMethods publishes only boolean browser-bootstrap truth: which tenant login
// routes are mounted and whether the separately authenticated Provider plane is
// attached. A fresh fail-closed install intentionally has no browser login, and
// the SPA needs this public truth so it does not advertise or probe a route that
// cannot exist. Provider metadata, tenant mappings, license contents, IdP details,
// and endpoint URLs remain authenticated.
func (a *API) authMethods(w http.ResponseWriter, r *http.Request) {
	methods := a.externalBrowserAuthMethods()
	methods.ProviderPlane = a.providerPlaneAvailable
	methods.LocalSetup = a.setupUnclaimed(r.Context())
	methods.Local = a.localSignInAvailable(r.Context())
	if methods.Local {
		party, err := a.passkeyParty(r)
		if err == nil {
			if tenant, found, err := a.store.LocalSignInTenant(r.Context()); err == nil && found {
				methods.LocalPasskey, _ = a.store.HasLocalPasskey(r.Context(), tenant, party.ID())
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	a.writeJSON(w, http.StatusOK, methods)
}

func (a *API) externalBrowserAuthMethods() authMethodsResponse {
	var methods authMethodsResponse
	if a.auth != nil {
		methods.OIDC = a.auth.OIDCEnabled || a.auth.Exchange != nil || a.auth.VerifyIDToken != nil
		methods.SAML = a.auth.SAMLEnabled || a.auth.VerifySAMLResponse != nil
		methods.LDAP = a.auth.LDAPEnabled || a.auth.VerifyLDAPLogin != nil
		methods.Kerberos = a.auth.KerberosEnabled || a.auth.KerberosLogin != nil
		methods.NTLM = a.auth.NTLMEnabled || a.auth.NTLMLogin != nil
		methods.LDAPPasswordChange = a.auth.ChangeLDAPPassword != nil
	}
	return methods
}

type ldapLoginRequest struct {
	Username string       `json:"username"`
	Password ldapPassword `json:"password"`
}

type ldapPasswordChangeRequest struct {
	Username        string       `json:"username"`
	CurrentPassword ldapPassword `json:"current_password"`
	NewPassword     ldapPassword `json:"new_password"`
}

// PasswordRefusedError carries a directory's own reason for refusing a new
// password (A81); the API answers 422 with that reason.
type PasswordRefusedError struct{ Reason string }

func (e *PasswordRefusedError) Error() string {
	return "the directory refused the new password: " + e.Reason
}

// authLDAPPasswordChange serves POST /auth/ldap/password (A81).
func (a *API) authLDAPPasswordChange(w http.ResponseWriter, r *http.Request) {
	if a.auth == nil || a.auth.ChangeLDAPPassword == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "LDAP password change is not configured"))
		return
	}
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	var req ldapPasswordChangeRequest
	if err := decodeLDAPAuthBody(w, r, &req); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid LDAP password change request"))
		return
	}
	defer req.CurrentPassword.wipe()
	defer req.NewPassword.wipe()
	if strings.TrimSpace(req.Username) == "" || len(req.CurrentPassword) == 0 || len(req.NewPassword) == 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "username, current_password and new_password are required"))
		return
	}
	if !a.allowLDAPAccount(w, req.Username) {
		return
	}
	err := a.auth.ChangeLDAPPassword(r.Context(), req.Username, []byte(req.CurrentPassword), []byte(req.NewPassword))
	var refused *PasswordRefusedError
	switch {
	case err == nil:
		a.ldapAccounts.succeed(req.Username)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	case errors.As(err, &refused):
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, "the directory refused the new password: "+refused.Reason))
	default:
		a.ldapAccounts.fail(req.Username)
		a.writeError(w, errStatus(http.StatusUnauthorized, "LDAP bind failed"))
	}
}

type ldapPassword []byte

// UnmarshalJSON decodes the JSON string into bytes WITHOUT going through a Go
// string, via the shared internal/secretjson decoder (AUD-201 follow-up
// I2/V14+V24).
//
// The obvious implementation — unmarshal into a string, then copy to []byte —
// silently defeats wipe() below. A Go string is immutable, so that copy of the
// password stays on the heap until the GC happens to collect it, and nothing can
// zero it in the meantime (AN-8).
//
// The previous hand-rolled decoder here defeated the wipe a second way: it grew
// its output from a cap-0 slice, so a 100-byte password left a trail of
// abandoned 8/16/32/64-byte prefix arrays on the heap that wipe() can never
// reach — the exact mechanism the Mongo builder fixed with preallocation. It
// had also diverged from secretjson: it accepted unescaped control bytes and
// folded lone or invalid surrogates to U+FFFD, lossy for a bind credential
// (two malformed inputs decoded to the same password bytes). secretjson
// preallocates exactly once, rejects both, and wipes the previous buffer; this
// wrapper keeps only the null case and the API-branded error.
//
// One residual worth naming: raw itself is the decoder's buffer over the request
// body and still holds the password. Wiping that is the HTTP layer's problem,
// not this type's, and it is a mutable []byte, so it remains addressable.
func (p *ldapPassword) UnmarshalJSON(raw []byte) error {
	if len(raw) == 4 && string(raw) == "null" {
		secret.Wipe(*p)
		*p = (*p)[:0]
		return nil
	}
	out, err := secretjson.UnquoteBytes(raw)
	if err != nil {
		return fmt.Errorf("api: password must be a valid JSON string")
	}
	secret.Wipe(*p)
	*p = out
	return nil
}

func (p ldapPassword) wipe() {
	for i := range p {
		p[i] = 0
	}
	runtime.KeepAlive(p)
}

// authLogin starts the OIDC flow: it sets short-lived state and nonce cookies
// and redirects the browser to the provider.
func (a *API) authLogin(w http.ResponseWriter, r *http.Request) {
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	returnTo := safeLoginReturnPath(r.URL.Query().Get("return_to"))
	authorizationEndpoint, _, err := a.auth.OIDCEndpoints(r.Context())
	if err != nil {
		a.refuseOIDCSignIn(w, r, http.StatusBadGateway, "the identity provider's settings could not be read", err, returnTo)
		return
	}
	state, err := auth.RandomState()
	if err != nil {
		a.writeError(w, err)
		return
	}
	nonce, err := auth.RandomState()
	if err != nil {
		a.writeError(w, err)
		return
	}
	pkceVerifier, err := auth.GeneratePKCEVerifier()
	if err != nil {
		a.writeError(w, err)
		return
	}
	pkceChallenge := auth.PKCEChallengeS256(pkceVerifier)
	if a.oidcPreLogin == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "OIDC pre-login store is not configured"))
		return
	}
	// A277: reauth=1 asks the provider for a fresh sign-in, which the
	// callback then proves from the id_token's auth_time.
	reauth := r.URL.Query().Get("reauth") == "1"
	preLoginID, err := a.oidcPreLogin.create(r.Context(), state, nonce, pkceVerifier, requestClientIP(r), r.UserAgent(), returnTo, reauth)
	if err != nil {
		var capacityErr oidcPreLoginCapacityError
		if errors.As(err, &capacityErr) {
			a.writeRateLimitExceeded(w, capacityErr.retryAfter)
			return
		}
		a.writeError(w, err)
		return
	}
	a.setTransientCookie(w, preLoginCookieName, preLoginID)
	a.setTransientCookie(w, stateCookieName, state)
	a.setTransientCookie(w, nonceCookieName, nonce)
	a.setTransientCookie(w, pkceCookieName, pkceVerifier)
	codeURL := auth.AuthCodeURL
	if reauth {
		codeURL = auth.ReauthenticationCodeURL
	}
	redirectURL, err := codeURL(authorizationEndpoint, a.auth.ClientID, a.auth.RedirectURI, state, nonce, pkceChallenge, a.auth.Scopes...)
	if err != nil {
		a.writeError(w, err)
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// authCallback completes the flow: verify state, exchange the code, verify the
// id_token against the nonce, mint a session, and redirect to the UI.
func (a *API) authCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	preLoginCookie, err := r.Cookie(preLoginCookieName)
	if err != nil || preLoginCookie.Value == "" || a.oidcPreLogin == nil {
		a.refuseOIDCSignIn(w, r, http.StatusBadRequest, "invalid OIDC pre-login state", errors.New("this browser started no sign-in, or it finished already"), "")
		return
	}
	preLogin, err := a.oidcPreLogin.consume(r.Context(), preLoginCookie.Value)
	if err != nil {
		a.refuseOIDCSignIn(w, r, http.StatusBadRequest, "invalid OIDC pre-login state", errors.New("the sign-in took too long, or its answer was already used"), "")
		return
	}
	refuse := func(status int, detail string, cause error) {
		a.refuseOIDCSignIn(w, r, status, detail, cause, preLogin.ReturnTo)
	}
	stateCookie, err := r.Cookie(stateCookieName)
	if err != nil || stateCookie.Value == "" ||
		!crypto.ConstantTimeEqual([]byte(stateCookie.Value), []byte(q.Get("state"))) ||
		!crypto.ConstantTimeEqual(preLogin.StateDigest, preLoginDigest(q.Get("state"))) {
		refuse(http.StatusBadRequest, "invalid OIDC state", nil)
		return
	}
	if err := a.checkPreLoginBinding(r, preLogin); err != nil {
		refuse(http.StatusBadRequest, "OIDC pre-login browser binding mismatch", err)
		return
	}
	if detail, err := a.checkAuthorizationResponseIssuer(r.Context(), q.Get("iss")); err != nil {
		refuse(http.StatusBadRequest, detail, err)
		return
	}
	// RFC 6749 section 4.1.2.1: the provider says why it signed nobody in, for
	// example that the person is not assigned to this application.
	if refusal := q.Get("error"); refusal != "" {
		refuse(http.StatusBadRequest, "the identity provider refused the sign-in",
			fmt.Errorf("%s: %s", logSafeName(refusal), logSafeName(q.Get("error_description"))))
		return
	}
	code := q.Get("code")
	if code == "" {
		refuse(http.StatusBadRequest, "missing authorization code", nil)
		return
	}
	pkceCookie, err := r.Cookie(pkceCookieName)
	if err != nil || pkceCookie.Value == "" {
		refuse(http.StatusBadRequest, "missing OIDC PKCE verifier", nil)
		return
	}
	if !crypto.ConstantTimeEqual(preLoginDigest(pkceCookie.Value), preLogin.VerifierDigest) {
		refuse(http.StatusBadRequest, "invalid OIDC PKCE verifier", nil)
		return
	}
	idToken, err := a.auth.Exchange(r.Context(), code, pkceCookie.Value)
	if err != nil {
		refuse(http.StatusBadGateway, "token exchange failed", err)
		return
	}
	// The nonce cookie is mandatory: without it, verification cannot bind the
	// id_token to this login attempt, so reject rather than proceed with an empty
	// (skipped) nonce (closing the replay window).
	nonceCookie, err := r.Cookie(nonceCookieName)
	if err != nil || nonceCookie.Value == "" || !crypto.ConstantTimeEqual(preLoginDigest(nonceCookie.Value), preLogin.NonceDigest) {
		refuse(http.StatusBadRequest, "missing OIDC nonce", nil)
		return
	}
	claims, err := a.auth.VerifyIDToken(idToken, nonceCookie.Value)
	if err != nil {
		refuse(http.StatusUnauthorized, "id_token verification failed", err)
		return
	}
	// A277: a fresh sign-in must be one. A provider that reused its session
	// (an auth_time before this sign-in began, or none) did not authenticate
	// the person again, so no session is minted and the old one stays as it
	// was. One minute allows for the provider's clock.
	if preLogin.Reauth && (claims.AuthTime == 0 || claims.AuthTime < preLogin.StartedAt.Add(-time.Minute).Unix()) {
		for _, name := range []string{preLoginCookieName, stateCookieName, nonceCookieName, pkceCookieName} {
			a.clearCookie(w, name)
		}
		if prefersLoginRecoveryPage(r) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			recovery := "/login?reauth=1&error=reauthentication_not_proven"
			if preLogin.ReturnTo != "" {
				recovery += "&return_to=" + url.QueryEscape(preLogin.ReturnTo)
			}
			http.Redirect(w, r, recovery, http.StatusSeeOther)
			return
		}
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "the identity provider did not sign you in again; a fresh sign-in is required").
			WithExtension("error", "insufficient_user_authentication"))
		return
	}
	// Per-user → tenant mapping (TENANT-004 / RED-004): resolve THIS user's tenant and
	// roles from its verified claims, replacing the single-DefaultTenant collapse. A
	// user that maps to no tenant is rejected (fail closed) rather than dropped into a
	// fallback tenant — so a misconfigured/unknown principal cannot silently land in
	// the wrong tenant. RLS then confines the minted session to exactly this tenant
	// (AN-1).
	tenantID, roles, err := a.resolveLoginTenant(claims)
	if err != nil {
		// This refusal left nothing in the server log. The log
		// names the subject and issuer to map; the browser and the response
		// keep them out of the URL and the body.
		a.refuseBrowserSignIn(w, r, "oidc", http.StatusForbidden, "no tenant for this user",
			fmt.Errorf("%w (subject %s, issuer %s)", err, logSafeName(claims.Subject), logSafeName(claims.Issuer)),
			"tenant_access_not_configured", preLogin.ReturnTo,
			preLoginCookieName, stateCookieName, nonceCookieName, pkceCookieName)
		return
	}
	a.issueLoginSessionWithReturn(w, r, claims, tenantID, roles, preLogin.ReturnTo,
		&auth.OIDCSessionBinding{Issuer: claims.Issuer, ClientID: claims.Audience, SID: claims.SID, IssuedAt: claims.IssuedAt},
		preLoginCookieName, stateCookieName, nonceCookieName, pkceCookieName)
}

// prefersLoginRecoveryPage keeps JSON API callers on the existing problem
// response while browser document navigation reaches actionable login guidance.
func prefersLoginRecoveryPage(r *http.Request) bool {
	htmlQuality, jsonQuality := 0.0, 0.0
	for _, value := range strings.Split(r.Header.Get("Accept"), ",") {
		mediaType, params, err := mime.ParseMediaType(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		quality := 1.0
		if raw, ok := params["q"]; ok {
			quality, err = strconv.ParseFloat(raw, 64)
			if err != nil || !(quality >= 0 && quality <= 1) {
				continue
			}
		}
		switch mediaType {
		case "text/html":
			htmlQuality = max(htmlQuality, quality)
		case "application/json", "application/problem+json", "application/*", "*/*":
			jsonQuality = max(jsonQuality, quality)
		}
	}
	return htmlQuality > 0 && htmlQuality >= jsonQuality
}

func (a *API) checkAuthorizationResponseIssuer(ctx context.Context, callbackIssuer string) (string, error) {
	_, required, err := a.auth.OIDCEndpoints(ctx)
	if err != nil {
		return "the identity provider's settings could not be read", err
	}
	if !required {
		return "", nil
	}
	if callbackIssuer == "" {
		return "missing OIDC issuer parameter", errors.New("the provider's answer has no iss parameter; " +
			"leave auth.oidc.authorization_response_iss_parameter_supported unset unless its discovery document announces it")
	}
	if a.auth.Issuer == "" || !crypto.ConstantTimeEqual([]byte(callbackIssuer), []byte(a.auth.Issuer)) {
		return "invalid OIDC issuer parameter", fmt.Errorf("the answer came from issuer %s", logSafeName(callbackIssuer))
	}
	return "", nil
}

func (a *API) checkPreLoginBinding(r *http.Request, preLogin oidcPreLoginEntry) error {
	if a.auth == nil {
		return nil
	}
	if !a.auth.DisablePreLoginUserAgentBinding && len(preLogin.UserAgentDigest) != 0 &&
		!crypto.ConstantTimeEqual(crypto.SHA256Sum([]byte(r.UserAgent())), preLogin.UserAgentDigest) {
		a.recordPreLoginMismatch(r.Context(), "user_agent")
		return errStatus(http.StatusBadRequest, "OIDC pre-login browser binding mismatch")
	}
	if !a.auth.DisablePreLoginIPBinding && preLogin.ClientIP != "" &&
		!crypto.ConstantTimeEqual([]byte(requestClientIP(r)), []byte(preLogin.ClientIP)) {
		a.recordPreLoginMismatch(r.Context(), "client_ip")
		return errStatus(http.StatusBadRequest, "OIDC pre-login browser binding mismatch")
	}
	return nil
}

func (a *API) recordPreLoginMismatch(ctx context.Context, reason string) {
	if a.auth == nil || a.auth.RecordPreLoginMismatch == nil {
		return
	}
	a.auth.RecordPreLoginMismatch(ctx, reason)
}

// authSAMLLogin starts an SP-initiated SAML flow and redirects the browser to the
// IdP's SSO endpoint.
func (a *API) authSAMLLogin(w http.ResponseWriter, r *http.Request) {
	if a.auth.SAMLLoginRedirect == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "SAML login is not configured"))
		return
	}
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	state, err := auth.RandomState()
	if err != nil {
		a.writeError(w, err)
		return
	}
	// A277-O1: reauth=1 asks the IdP to authenticate the person again
	// (ForceAuthn); the ACS proves it from the assertion's AuthnInstant.
	reauth := r.URL.Query().Get("reauth") == "1"
	redirect := a.auth.SAMLLoginRedirect
	if reauth {
		if a.auth.SAMLFreshLoginRedirect == nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "a fresh SAML sign-in is not configured"))
			return
		}
		redirect = a.auth.SAMLFreshLoginRedirect
	}
	redirectURL, requestID, err := redirect(state)
	if err != nil {
		a.writeError(w, errStatus(http.StatusBadGateway, "SAML AuthnRequest failed"))
		return
	}
	if err := a.setSAMLReturnCookies(w, r, state, requestID); err != nil {
		a.writeError(w, errStatus(http.StatusInternalServerError, "SAML return context could not be created"))
		return
	}
	a.setTransientCookie(w, samlStateCookieName, state)
	a.setTransientCookie(w, samlRequestIDCookieName, requestID)
	if reauth {
		a.setTransientCookie(w, samlReauthCookieName, strconv.FormatInt(time.Now().Unix(), 10))
	} else {
		a.clearCookie(w, samlReauthCookieName)
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// authSAMLACS completes both SP-initiated and IdP-initiated SAML POST-binding
// login, then mints the normal browser session.
func (a *API) authSAMLACS(w http.ResponseWriter, r *http.Request) {
	if a.auth.VerifySAMLResponse == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "SAML login is not configured"))
		return
	}
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	// M0029: the POST binding is always a urlencoded form, so any other body
	// type (a cross-site text/plain form) is refused before it is parsed.
	if r.Method == http.MethodPost && !isSAMLFormContentType(r.Header.Get("Content-Type")) {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid SAML response"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLResponseBytes)
	if err := r.ParseForm(); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid SAML response"))
		return
	}
	var possibleRequestIDs []string
	var returnTo string
	clearCookies := []string{samlReturnCookie0, samlReturnCookie1}
	if relayState := r.Form.Get("RelayState"); relayState != "" {
		// The cookies stay: another site can post here with any state, and must not
		// end a sign-in that this browser has under way.
		refuse := func(detail string, cause error) {
			a.refuseBrowserSignIn(w, r, "saml", http.StatusBadRequest, detail, cause, "sign_in_refused", "")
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
		returnTo, err = a.samlReturnPath(r, relayState, requestIDCookie.Value)
		if err != nil {
			refuse("invalid or expired SAML return context; restart sign-in", err)
			return
		}
		clearCookies = append(clearCookies, samlStateCookieName, samlRequestIDCookieName, samlReauthCookieName)
	}
	claims, err := a.auth.VerifySAMLResponse(r, possibleRequestIDs)
	if err != nil {
		a.refuseBrowserSignIn(w, r, "saml", http.StatusUnauthorized, "SAML response verification failed", err, "sign_in_refused", returnTo, clearCookies...)
		return
	}
	// C0292: a verified response is accepted once. The replay window is the
	// verifier's freshness bound, so a second post of the same bytes is refused.
	if !a.samlReplay.firstUse(r.Form.Get("SAMLResponse"), time.Now()) {
		a.refuseBrowserSignIn(w, r, "saml", http.StatusUnauthorized, "SAML response verification failed", errors.New("this SAML response was already used"), "sign_in_refused", returnTo, clearCookies...)
		return
	}
	// A277-O1: a fresh sign-in must be one. An IdP that reused its session
	// (an AuthnInstant before this sign-in began, or none) did not
	// authenticate the person again, so no session is minted and the old one
	// stays as it was. One minute allows for the IdP's clock.
	if started, fresh := a.samlReauthStarted(r, possibleRequestIDs); fresh &&
		(claims.AuthTime == 0 || claims.AuthTime < started.Add(-time.Minute).Unix()) {
		for _, name := range clearCookies {
			a.clearCookie(w, name)
		}
		if prefersLoginRecoveryPage(r) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			recovery := "/login?reauth=1&error=reauthentication_not_proven"
			if returnTo != "" {
				recovery += "&return_to=" + url.QueryEscape(returnTo)
			}
			http.Redirect(w, r, recovery, http.StatusSeeOther)
			return
		}
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "the identity provider did not sign you in again; a fresh sign-in is required").
			WithExtension("error", "insufficient_user_authentication"))
		return
	}
	resolve := a.auth.ResolveSAMLTenant
	if resolve == nil {
		resolve = a.auth.ResolveTenant
	}
	tenantID, roles, err := a.resolveLoginTenantWith(claims, resolve)
	if err != nil {
		a.refuseBrowserSignIn(w, r, "saml", http.StatusForbidden, "no tenant for this user", err, "tenant_access_not_configured", returnTo, clearCookies...)
		return
	}
	// C0292: the same response is also refused by every replica and after a
	// restart, through the tenant's single-use record.
	if first, err := a.firstSAMLResponse(r.Context(), tenantID, r.Form.Get("SAMLResponse")); err != nil {
		a.writeError(w, err)
		return
	} else if !first {
		a.refuseBrowserSignIn(w, r, "saml", http.StatusUnauthorized, "SAML response verification failed", errors.New("this SAML response was already used"), "sign_in_refused", returnTo, clearCookies...)
		return
	}
	// C0292: the assertion ID is single-use too, so a re-wrapped copy of a
	// used assertion (different bytes, same signed assertion) is refused.
	if claims.SAMLAssertionID != "" {
		if first, err := a.firstSAMLAssertion(r.Context(), tenantID, claims); err != nil {
			a.writeError(w, err)
			return
		} else if !first {
			a.refuseBrowserSignIn(w, r, "saml", http.StatusUnauthorized, "SAML response verification failed", errors.New("this SAML assertion was already used"), "sign_in_refused", returnTo, clearCookies...)
			return
		}
	}
	a.issueLoginSessionWithBindings(w, r, claims, tenantID, roles, returnTo, nil, &auth.SAMLSessionBinding{Issuer: claims.Issuer, NameID: claims.SAMLNameID, SessionIndex: claims.SAMLSessionIndex}, clearCookies...)
}

// samlReauthStarted is when an SP-initiated fresh sign-in began (A277-O1);
// only a response correlated to that sign-in's own request carries it.
func (a *API) samlReauthStarted(r *http.Request, possibleRequestIDs []string) (time.Time, bool) {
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

func (a *API) authSAMLMetadata(w http.ResponseWriter, _ *http.Request) {
	if a.auth.SAMLMetadata == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "SAML metadata is not configured"))
		return
	}
	data, err := a.auth.SAMLMetadata()
	if err != nil {
		a.writeError(w, err)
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

// decodeLDAPAuthBody reads a pre-login LDAP request (M0029): it must be declared
// application/json, which a cross-site form cannot send, and must hold exactly
// one JSON value, so a text/plain form body cannot pass as one.
func decodeLDAPAuthBody(w http.ResponseWriter, r *http.Request, v any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("content type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLDAPLoginBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the request body")
	}
	return nil
}

// authLDAPLogin completes a username/password directory bind, maps directory
// groups to tenant roles, then mints the normal browser session.
func (a *API) authLDAPLogin(w http.ResponseWriter, r *http.Request) {
	if a.auth.VerifyLDAPLogin == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "LDAP login is not configured"))
		return
	}
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	var req ldapLoginRequest
	if err := decodeLDAPAuthBody(w, r, &req); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid LDAP login request"))
		return
	}
	defer req.Password.wipe()
	if !a.allowLDAPAccount(w, req.Username) {
		return
	}
	claims, err := a.auth.VerifyLDAPLogin(r.Context(), req.Username, []byte(req.Password))
	if err != nil {
		if errors.Is(err, auth.ErrPasswordChangeRequired) {
			// A81: the credential is right but the directory wants it changed;
			// the console opens the password-change form on this problem.
			a.writeProblem(w, problem.New(http.StatusForbidden, "password change required"))
			return
		}
		a.ldapAccounts.fail(req.Username)
		// The reason (unreachable directory, TLS trust, unknown user, the
		// directory's bind answer) goes to the operator log only; the person
		// signing in learns nothing that tells an attacker which part failed.
		slog.Warn("ldap sign-in refused", slog.String("username", logSafeName(req.Username)), slog.String("reason", err.Error()))
		a.writeError(w, errStatus(http.StatusUnauthorized, "LDAP bind failed"))
		return
	}
	a.ldapAccounts.succeed(req.Username)
	resolve := a.auth.ResolveLDAPTenant
	if resolve == nil {
		resolve = a.auth.ResolveTenant
	}
	tenantID, roles, err := a.resolveLoginTenantWith(claims, resolve)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusForbidden, "no tenant for this user"))
		return
	}
	// A277: the directory just verified the password the person typed, so
	// this sign-in is fresh as of now.
	claims.AuthTime = time.Now().Unix()
	a.issueLoginSession(w, r, claims, tenantID, roles)
}

// authKerberosLogin serves GET /auth/kerberos/login (A79): the SPNEGO
// negotiation runs behind the cryptography boundary; once the ticket verifies,
// the principal is mapped to a tenant and the normal browser session is minted,
// honoring a local return_to like the other login routes.
func (a *API) authKerberosLogin(w http.ResponseWriter, r *http.Request) {
	if a.auth == nil || a.auth.KerberosLogin == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "Kerberos login is not configured"))
		return
	}
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	a.kerberosOnce.Do(func() {
		a.kerberosHandler = a.auth.KerberosLogin(func(w http.ResponseWriter, r *http.Request, claims auth.Claims) {
			resolve := a.auth.ResolveKerberosTenant
			if resolve == nil {
				resolve = a.auth.ResolveTenant
			}
			returnTo := safeLoginReturnPath(r.URL.Query().Get("return_to"))
			tenantID, roles, err := a.resolveLoginTenantWith(claims, resolve)
			if err != nil {
				a.refuseBrowserSignIn(w, r, "kerberos", http.StatusForbidden, "no tenant for this user",
					fmt.Errorf("%w (subject %s)", err, logSafeName(claims.Subject)), "tenant_access_not_configured", returnTo)
				return
			}
			if claims, err = a.directoryAccountClaims(r.Context(), tenantID, claims); err != nil {
				a.writeError(w, err)
				return
			}
			a.issueLoginSessionWithReturn(w, r, claims, tenantID, roles, returnTo, nil)
		})
	})
	a.kerberosHandler.ServeHTTP(w, r)
}

// authNTLMLogin serves GET /auth/ntlm/login (A80): the NTLM challenge sequence
// is relayed to the configured domain-joined helper; once it reports the
// authenticated account, the account is mapped to a tenant and the normal
// browser session is minted, honoring a local return_to.
func (a *API) authNTLMLogin(w http.ResponseWriter, r *http.Request) {
	if a.auth == nil || a.auth.NTLMLogin == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "NTLM login is not configured"))
		return
	}
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	a.ntlmOnce.Do(func() {
		a.ntlmHandler = a.auth.NTLMLogin(func(w http.ResponseWriter, r *http.Request, claims auth.Claims) {
			resolve := a.auth.ResolveNTLMTenant
			if resolve == nil {
				resolve = a.auth.ResolveTenant
			}
			returnTo := safeLoginReturnPath(r.URL.Query().Get("return_to"))
			tenantID, roles, err := a.resolveLoginTenantWith(claims, resolve)
			if err != nil {
				a.refuseBrowserSignIn(w, r, "ntlm", http.StatusForbidden, "no tenant for this user",
					fmt.Errorf("%w (subject %s)", err, logSafeName(claims.Subject)), "tenant_access_not_configured", returnTo)
				return
			}
			if claims, err = a.directoryAccountClaims(r.Context(), tenantID, claims); err != nil {
				a.writeError(w, err)
				return
			}
			a.issueLoginSessionWithReturn(w, r, claims, tenantID, roles, returnTo, nil)
		})
	})
	a.ntlmHandler.ServeHTTP(w, r)
}

// directoryAccountClaims gives a Kerberos or NTLM sign-in the subject its
// tenant already records for the account (C0130). The verifiers hand over one
// canonical spelling, but a member recorded before they did, or added by hand,
// may be spelled otherwise, and the offboard and role records match a subject
// byte for byte. Signing in under the recorded spelling keeps those records in
// force for every spelling the directory accepts.
func (a *API) directoryAccountClaims(ctx context.Context, tenantID string, claims auth.Claims) (auth.Claims, error) {
	if a.store == nil || tenantID == "" || claims.Subject == "" {
		return claims, nil
	}
	recorded, found, err := a.store.TenantMemberSubjectSpelling(ctx, tenantID, claims.Subject)
	if err != nil {
		return auth.Claims{}, err
	}
	if found {
		claims.Subject = recorded
	}
	return claims, nil
}

func (a *API) issueLoginSession(w http.ResponseWriter, r *http.Request, claims auth.Claims, tenantID string, roles []string, clearCookies ...string) {
	a.issueLoginSessionWithReturn(w, r, claims, tenantID, roles, "", nil, clearCookies...)
}

func (a *API) issueLoginSessionWithReturn(w http.ResponseWriter, r *http.Request, claims auth.Claims, tenantID string, roles []string, returnTo string, binding *auth.OIDCSessionBinding, clearCookies ...string) {
	a.issueLoginSessionWithBindings(w, r, claims, tenantID, roles, returnTo, binding, nil, clearCookies...)
}

// issueLoginSessionWithBindings mints the browser session, remembering the IdP
// session binding the login path verified: OIDC (back-channel logout) or SAML
// (single logout, A78). A SAML binding without a NameID issues a plain session.
// admitLoginSource keeps one member record on one login source (C0065). A
// member record's roles replace the sign-in's roles for whoever presents its
// subject, so a second login method that can produce the same subject string
// must not inherit them. The first sign-in binds an unbound record. A sign-in
// from another enabled source is refused; if the bound source is no longer
// enabled, the record moves to the source that signs in. A subject with no
// active member record is not bound: it holds only its own method's roles.
func (a *API) admitLoginSource(ctx context.Context, tenantID, subject, source string) error {
	if a.store == nil || a.orch == nil || source == "" || tenantID == "" || subject == "" {
		return nil
	}
	_, status, bound, found, _, err := a.store.MemberSessionAuthorityWithSource(ctx, tenantID, subject)
	if err != nil {
		return err
	}
	if !found {
		// An administrator needs this exact name to give the person a role, and an
		// identity provider's is often an opaque ID.
		slog.Info("a person signed in without a member record", slog.String("subject", logSafeName(subject)),
			slog.String("tenant_id", tenantID), slog.String("method", source))
		return nil
	}
	if status != "active" || bound == source {
		return nil
	}
	// "local" is the passphrase kept in this control plane. It is always an
	// enabled source, so a record bound to it never moves to an identity
	// provider, and an identity provider that can produce the same subject
	// string cannot take the record over.
	if bound == "local" || (bound != "" && (len(a.auth.LoginSources) == 0 || slices.Contains(a.auth.LoginSources, bound))) {
		return errOtherSignInMethod
	}
	return a.orch.BindMemberLoginSource(ctx, tenantID, subject, source, bound)
}

// errOtherSignInMethod refuses a sign-in to a member record that another login method
// holds.
var errOtherSignInMethod = errStatus(http.StatusForbidden, "this account signs in with another login method")

func (a *API) issueLoginSessionWithBindings(w http.ResponseWriter, r *http.Request, claims auth.Claims, tenantID string, roles []string, returnTo string, binding *auth.OIDCSessionBinding, samlBinding *auth.SAMLSessionBinding, clearCookies ...string) {
	source := auth.LoginSource(claims.Method)
	refuse := func(err error) { a.refuseVerifiedSignIn(w, r, claims, err, returnTo, clearCookies...) }
	// C0448: every browser sign-in ends here (OIDC, SAML, LDAP, Kerberos, NTLM).
	// A directory or IdP that supplies a subject in the control plane's own
	// namespace gets no session, whichever source verified it.
	if auth.ReservedSubject(claims.Subject) {
		refuse(errStatus(http.StatusForbidden, "sign-in subjects starting with "+auth.ReservedSubjectPrefix+" are reserved for the control plane"))
		return
	}
	if err := a.admitLoginSource(r.Context(), tenantID, claims.Subject, source); err != nil {
		refuse(err)
		return
	}
	in := auth.SignIn{Subject: claims.Subject, TenantID: tenantID, Email: claims.Email, Roles: roles, OIDC: binding, Source: source}
	if samlBinding != nil && samlBinding.NameID != "" && binding == nil {
		in.SAML = samlBinding
	}
	if claims.AuthTime > 0 {
		in.AuthTime = time.Unix(claims.AuthTime, 0)
	}
	token, err := a.auth.Sessions.IssueSignIn(r.Context(), in)
	if errors.Is(err, auth.ErrOIDCSessionLoggedOut) {
		err = errStatus(http.StatusUnauthorized, "identity provider session has signed out; start a new sign-in")
	}
	if err != nil {
		refuse(err)
		return
	}
	if err := a.recordSSOSignIn(r.Context(), claims, tenantID, roles, source); err != nil {
		refuse(err)
		return
	}
	a.setSessionCookie(w, token)
	// M1-L2: a browser sign-in is a use of the person's sign-in, by network.
	a.noteBrowserSignIn(r, tenantID, claims.Subject)
	// Issue a fresh double-submit CSRF token bound to this session (SEC-007). The SPA
	// reads it from the non-HttpOnly cookie and echoes it in X-CSRF-Token on every
	// mutating request; enforceCSRF rejects a session-authenticated mutation whose
	// header does not match the cookie, so a cross-site forged POST (which cannot read
	// the cookie to set the header) fails closed.
	csrf, err := auth.RandomState()
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.setCSRFCookie(w, csrf)
	for _, name := range clearCookies {
		a.clearCookie(w, name)
	}
	if redirectLoginReturn(w, r, returnTo) {
		return
	}
	redirect := a.auth.LoginRedirect
	if redirect == "" {
		redirect = "/"
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}

// resolveLoginTenant maps a verified OIDC user to its tenant and RBAC roles
// (TENANT-004). It delegates to the configured ResolveTenant mapper; when that is
// unset it fails closed (no tenant can be resolved) rather than falling back to a
// single default — a session is never minted without a real, per-user tenant. A
// resolved-but-empty tenant is also rejected (fail closed under RLS, AN-1).
func (a *API) resolveLoginTenant(claims auth.Claims) (string, []string, error) {
	return a.resolveLoginTenantWith(claims, a.auth.ResolveTenant)
}

func (a *API) resolveLoginTenantWith(claims auth.Claims, resolve func(auth.Claims) (string, []string, error)) (string, []string, error) {
	if resolve == nil {
		return "", nil, auth.ErrNoTenant
	}
	tenantID, roles, err := resolve(claims)
	if err != nil {
		return "", nil, err
	}
	if tenantID == "" {
		return "", nil, auth.ErrNoTenant
	}
	return tenantID, roles, nil
}

// authMe returns the current session's principal, or 401 if unauthenticated.
func (a *API) authMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.sessionFrom(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	roles, permissions, err := a.sessionRoleSummary(r.Context(), sess)
	if err != nil {
		a.writeError(w, err)
		return
	}
	me := meResponse{
		Subject:     sess.Subject,
		TenantID:    sess.TenantID,
		Email:       sess.Email,
		Roles:       roles,
		Permissions: permissions,
		Locale:      preferredWebLocale(r.Header.Get("Accept-Language")),
	}
	if sess.Source == providerWorkSource && a.store != nil {
		tenant, err := a.store.GetTenant(r.Context(), sess.TenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		me.ProviderWork = &providerWorkBanner{Workspace: tenant.Name, Role: strings.Join(sess.Roles, ", "),
			ExpiresAt: time.Unix(sess.ExpiresAt, 0).UTC()}
	}
	if sess.Source == "local" {
		me.LocalReauthentication = true
		me.CanInviteAdministrator = slices.Contains(roles, "admin")
		me.PasskeyEnrollment = "available"
		if _, err := a.passkeyParty(r); err != nil {
			me.PasskeyEnrollment = "server_name_required"
		}
	}
	if sess.AuthTime > 0 {
		at := time.Unix(sess.AuthTime, 0).UTC()
		me.SignedInAt = &at
	}
	a.writeJSON(w, http.StatusOK, me)
}

func (a *API) sessionRoleSummary(ctx context.Context, sess auth.Session) ([]string, []string, error) {
	roleNames, err := a.sessionRoleNames(ctx, sess)
	if err != nil {
		return nil, nil, err
	}
	resolved, err := a.resolveRoles(ctx, sess.TenantID, roleNames)
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	permissions := make([]string, 0, len(roleNames))
	for _, name := range roleNames {
		role, ok := resolved[name]
		if !ok {
			continue
		}
		for _, perm := range role.Permissions {
			value := string(perm)
			if value == "" || seen[value] {
				continue
			}
			seen[value] = true
			permissions = append(permissions, value)
		}
	}
	sort.Strings(permissions)
	return roleNames, permissions, nil
}

// authLogout clears cookies only after server-side authority was revoked (or
// confirmed absent). A store outage must leave the browser with its exact cookie
// so it can retry; a 204 in that state would falsely report completed logout.
func (a *API) authLogout(w http.ResponseWriter, r *http.Request) {
	if !a.enforceCSRF(w, r) {
		return
	}
	var samlSession *auth.Session
	if a.auth != nil && a.auth.Sessions != nil {
		if cookie, err := r.Cookie(a.browserSessionCookieName()); err == nil {
			session, err := a.auth.Sessions.VerifyForLogoutContext(r.Context(), cookie.Value)
			if err == nil {
				err = a.auth.Sessions.RevokeContext(r.Context(), session.TenantID, session.ID)
				if err == nil && session.SAMLNameID != "" {
					samlSession = &session
				}
			}
			if err != nil && !errors.Is(err, auth.ErrSessionInvalid) &&
				!errors.Is(err, auth.ErrSessionExpired) && !errors.Is(err, auth.ErrSessionNotFound) {
				a.writeError(w, errStatus(http.StatusServiceUnavailable, "session revocation is not confirmed; retry logout"))
				return
			}
		}
	}
	a.clearCookie(w, a.browserSessionCookieName())
	a.clearCookie(w, csrfCookieName)
	// A78: a SAML-born session is also ended at the IdP. The local session is
	// already revoked above; the browser is handed the IdP's single logout
	// redirect, and the IdP's LogoutResponse lands on /auth/saml/slo.
	if samlSession != nil && a.auth.SAMLSingleLogout && a.auth.SAMLLogoutRedirect != nil {
		relayState, err := auth.RandomState()
		if err != nil {
			a.writeError(w, err)
			return
		}
		logoutURL, requestID, err := a.auth.SAMLLogoutRedirect(samlSession.SAMLNameID, samlSession.SAMLSessionIndex, relayState)
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadGateway, "SAML logout request could not be built; the local session is signed out"))
			return
		}
		binding, err := a.auth.Sessions.SealLoginReturn(samlLogoutBindingPurpose, relayState, requestID, "/")
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadGateway, "SAML logout context could not be issued; the local session is signed out"))
			return
		}
		a.setTransientCookie(w, samlLogoutStateCookieName, relayState)
		a.setTransientCookie(w, samlLogoutRequestIDCookieName, requestID)
		a.setTransientCookie(w, samlLogoutBindingCookieName, binding)
		a.writeJSON(w, http.StatusOK, map[string]string{"logout_url": logoutURL})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

const (
	samlLogoutStateCookieName     = "trstctl_saml_logout_state"
	samlLogoutRequestIDCookieName = "trstctl_saml_logout_request_id"
	samlLogoutBindingCookieName   = "trstctl_saml_logout_binding"
	samlLogoutBindingPurpose      = "tenant-saml-logout"
)

// authSAMLSLO is the SP's single logout service (A78). A SAMLResponse answers
// this browser's own sign-out (SP-initiated): it must match the request this
// browser started, and then the browser lands on the login page. A SAMLRequest
// is the IdP ending the user's sessions (IdP-initiated): it is verified against
// the IdP metadata, every session of that NameID in the tenant the SAML mapping
// resolves is revoked, and the IdP receives a LogoutResponse.
func (a *API) authSAMLSLO(w http.ResponseWriter, r *http.Request) {
	if a.auth == nil || !a.auth.SAMLSingleLogout || a.auth.VerifySAMLLogoutResponse == nil || a.auth.VerifySAMLLogoutRequest == nil {
		a.writeProblem(w, problem.New(http.StatusNotFound, "SAML single logout is not configured"))
		return
	}
	if len(r.URL.RawQuery) > 384<<10 {
		a.writeError(w, errStatus(http.StatusRequestEntityTooLarge, "SAML logout query is too large"))
		return
	}
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	select {
	case a.samlLogoutSlots <- struct{}{}:
		defer func() { <-a.samlLogoutSlots }()
	default:
		a.writeRateLimitExceeded(w, time.Second)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLResponseBytes)
	if err := r.ParseForm(); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid SAML logout message"))
		return
	}
	switch {
	case r.Form.Get("SAMLResponse") != "":
		stateCookie, err := r.Cookie(samlLogoutStateCookieName)
		requestCookie, reqErr := r.Cookie(samlLogoutRequestIDCookieName)
		bindingCookie, bindingErr := r.Cookie(samlLogoutBindingCookieName)
		if err != nil || reqErr != nil || bindingErr != nil || a.auth.Sessions == nil ||
			stateCookie.Value == "" || requestCookie.Value == "" || stateCookie.Value != r.Form.Get("RelayState") {
			a.writeError(w, errStatus(http.StatusBadRequest, "SAML logout response does not belong to a sign-out this browser started"))
			return
		}
		if destination, err := a.auth.Sessions.OpenLoginReturn(samlLogoutBindingPurpose,
			stateCookie.Value, requestCookie.Value, bindingCookie.Value); err != nil || destination != "/" {
			a.writeError(w, errStatus(http.StatusBadRequest, "SAML logout response does not belong to a sign-out this browser started"))
			return
		}
		if err := a.auth.VerifySAMLLogoutResponse(r, requestCookie.Value); err != nil {
			a.writeError(w, errStatus(http.StatusUnauthorized, "SAML logout response verification failed"))
			return
		}
		a.clearCookie(w, samlLogoutStateCookieName)
		a.clearCookie(w, samlLogoutRequestIDCookieName)
		a.clearCookie(w, samlLogoutBindingCookieName)
		a.clearCookie(w, a.browserSessionCookieName())
		a.clearCookie(w, csrfCookieName)
		redirect := a.auth.LoginRedirect
		if redirect == "" {
			redirect = "/"
		}
		http.Redirect(w, r, redirect, http.StatusFound)
	case r.Form.Get("SAMLRequest") != "":
		logout, err := a.auth.VerifySAMLLogoutRequest(r)
		if err != nil {
			a.writeError(w, errStatus(http.StatusUnauthorized, "SAML logout request verification failed"))
			return
		}
		resolve := a.auth.ResolveSAMLTenant
		if resolve == nil {
			resolve = a.auth.ResolveTenant
		}
		// C0216: a LogoutRequest carries the NameID and nothing else, so the
		// sessions are found by the IdP and NameID the sign-in recorded, in
		// whichever tenant and under whichever subject the sign-in mapped to.
		var located auth.SAMLLogoutOutcome
		if a.auth.Sessions != nil {
			located, err = a.auth.Sessions.RevokeSAMLBindingContext(r.Context(), logout.Issuer, logout.NameID, logout.SessionIndex, logout.IssueInstant)
			if err != nil {
				a.writeError(w, errStatus(http.StatusServiceUnavailable, "session revocation is not confirmed; the identity provider may retry"))
				return
			}
		}
		// Sessions from before that record are found the earlier way: by the
		// tenant the NameID alone maps to.
		tenantID, _, mapErr := a.resolveLoginTenantWith(auth.Claims{Subject: logout.NameID, Issuer: logout.Issuer, SAMLNameID: logout.NameID}, resolve)
		if mapErr != nil && located.Known == 0 {
			// Nothing here is known by that name: the IdP is not told Success.
			a.writeProblem(w, problem.New(http.StatusForbidden, "the SAML logout request names a user with no session on record and no tenant; nothing was signed out"))
			return
		}
		if mapErr != nil {
			tenantID = located.Tenants[0]
		}
		if a.auth.Sessions != nil && mapErr == nil {
			// M0042: only sessions that existed when the IdP issued the request
			// end, so a replay cannot sign out a later sign-in.
			if err := a.auth.Sessions.RevokeSubjectCreatedBeforeContext(r.Context(), tenantID, logout.NameID, logout.SessionIndex, logout.IssueInstant); err != nil {
				a.writeError(w, errStatus(http.StatusServiceUnavailable, "session revocation is not confirmed; the identity provider may retry"))
				return
			}
		}
		// M0042: a request ID is honored once. The record follows the
		// revocation, which is idempotent, so an IdP retry after a failed
		// revocation is not mistaken for a replay.
		first, err := a.firstSAMLLogoutRequest(r.Context(), tenantID, logout)
		if err != nil {
			a.writeError(w, errStatus(http.StatusServiceUnavailable, "SAML logout request could not be recorded; the identity provider may retry"))
			return
		}
		if !first {
			a.writeError(w, errStatus(http.StatusBadRequest, "SAML logout request was already processed"))
			return
		}
		if a.auth.SAMLLogoutResponseRedirect == nil {
			w.WriteHeader(http.StatusOK)
			return
		}
		responseURL, err := a.auth.SAMLLogoutResponseRedirect(logout.ID, r.Form.Get("RelayState"))
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadGateway, "the sessions are signed out but the SAML logout response could not be built"))
			return
		}
		a.clearCookie(w, a.browserSessionCookieName())
		a.clearCookie(w, csrfCookieName)
		http.Redirect(w, r, responseURL, http.StatusFound)
	default:
		a.writeError(w, errStatus(http.StatusBadRequest, "the SAML logout message carries neither SAMLRequest nor SAMLResponse"))
	}
}

// firstSAMLResponse records the digest of a verified SAML response per tenant
// and reports whether it had not been used. The record lives as long as the
// in-process cache's window and is shared by replicas and kept across
// restarts; without a store the per-process cache above is the only guard.
func (a *API) firstSAMLResponse(ctx context.Context, tenantID, response string) (bool, error) {
	if a.store == nil || response == "" {
		return true, nil
	}
	key := crypto.SHA256Hex([]byte(response))
	return a.store.FirstMachineCredentialUse(ctx, tenantID, "saml-acs", key, time.Now().Add(samlReplayTTL), 0)
}

// firstSAMLAssertion records the assertion ID per tenant and IdP and reports
// whether it had not been used (C0292).
func (a *API) firstSAMLAssertion(ctx context.Context, tenantID string, claims auth.Claims) (bool, error) {
	key := crypto.SHA256Hex([]byte(claims.Issuer + "\x00" + claims.SAMLAssertionID))
	if a.store == nil {
		return a.samlReplay.firstUse("saml-assertion\x00"+tenantID+"\x00"+key, time.Now()), nil
	}
	return a.store.FirstMachineCredentialUse(ctx, tenantID, "saml-assertion", key, time.Now().Add(samlReplayTTL), 0)
}

// samlLogoutReplayTTL outlives the verifier's IssueInstant window plus its
// clock skew, so a request cannot be replayed after its record is gone.
const samlLogoutReplayTTL = 10 * time.Minute

// firstSAMLLogoutRequest records the request's ID per tenant and IdP and
// reports whether it had not been seen. It is durable when the API has a store
// (shared by replicas, kept across restarts) and per process otherwise.
func (a *API) firstSAMLLogoutRequest(ctx context.Context, tenantID string, logout auth.SAMLLogoutRequest) (bool, error) {
	if logout.ID == "" {
		return true, nil
	}
	key := crypto.SHA256Hex([]byte(logout.Issuer + "\x00" + logout.ID))
	if a.store == nil {
		return a.samlReplay.firstUse("saml-logout\x00"+tenantID+"\x00"+key, time.Now()), nil
	}
	return a.store.FirstMachineCredentialUse(ctx, tenantID, "saml-logout", key, time.Now().Add(samlLogoutReplayTTL), 0)
}

func preferredWebLocale(acceptLanguage string) string {
	bestLocale := ""
	bestQuality := -1.0
	for _, raw := range strings.Split(acceptLanguage, ",") {
		tag, quality := parseAcceptLanguageRange(raw)
		if tag == "" || quality <= 0 {
			continue
		}
		locale := webLocaleForLanguageTag(tag)
		if locale == "" || quality <= bestQuality {
			continue
		}
		bestLocale = locale
		bestQuality = quality
	}
	return bestLocale
}

func parseAcceptLanguageRange(raw string) (string, float64) {
	parts := strings.Split(raw, ";")
	tag := strings.TrimSpace(parts[0])
	quality := 1.0
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "q") {
			continue
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			return tag, 0
		}
		quality = parsed
	}
	return tag, quality
}

func webLocaleForLanguageTag(tag string) string {
	switch strings.ToLower(tag) {
	case "en-us", "en":
		return "en-US"
	case "es-es", "es":
		return "es-ES"
	case "en-xa":
		return "en-XA"
	case "ar-xb":
		return "ar-XB"
	}
	lang := strings.Split(tag, "-")[0]
	switch strings.ToLower(lang) {
	case "en":
		return "en-US"
	case "es":
		return "es-ES"
	case "ar", "fa", "he", "ur":
		return "ar-XB"
	}
	return ""
}

func (a *API) authOIDCBackChannelLogout(w http.ResponseWriter, r *http.Request) {
	if a.auth == nil || a.auth.VerifyOIDCLogoutToken == nil || a.auth.Sessions == nil {
		a.writeError(w, errStatus(http.StatusNotFound, "OIDC back-channel logout is not configured"))
		return
	}
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	// C0314: a logout token is a few KiB.
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid back-channel logout request"))
		return
	}
	raw := r.Form.Get("logout_token")
	if raw == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "missing logout_token"))
		return
	}
	claims, err := a.auth.VerifyOIDCLogoutToken(raw)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrLogoutTokenReplay), errors.Is(err, auth.ErrLogoutTokenInvalid):
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid logout_token"))
		default:
			a.writeError(w, errStatus(http.StatusUnauthorized, "logout_token verification failed"))
		}
		return
	}
	if err := a.auth.Sessions.LogoutOIDCContext(r.Context(), claims, crypto.SHA256Hex([]byte(raw))); err != nil {
		if a.auth.ReleaseOIDCLogoutJTI != nil {
			a.auth.ReleaseOIDCLogoutJTI(claims.JTI)
		}
		if errors.Is(err, auth.ErrLogoutTokenReplay) {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid logout_token"))
			return
		}
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "OIDC logout revocation is not confirmed; retry the assertion"))
		return
	}
	w.WriteHeader(http.StatusOK)
}

// enforceCSRF implements double-submit CSRF protection for the cookie-session path
// (SEC-007). It applies ONLY to requests authenticated by the session cookie: a
// bearer-token (Authorization header) request is CSRF-immune (a browser does not
// attach the header cross-site) and is exempt, as are safe methods (GET/HEAD/
// OPTIONS, which must not mutate). For a session-authenticated mutating request it
// requires the X-CSRF-Token header to be present and to constant-time-equal the
// trstctl_csrf cookie; a cross-site attacker can ride the session cookie but
// cannot read the CSRF cookie to set the header, so a forged POST is rejected. It
// returns true when the request may proceed and false (after writing 403) otherwise.
func (a *API) enforceCSRF(w http.ResponseWriter, r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return a.enforceCSRFAnyMethod(w, r)
}

// enforceCSRFAnyMethod applies the double-submit check to a cookie-session
// request whatever its method. A route whose GET changes state (a Vault-shaped
// dynamic-credential lease open) calls it directly (C0290).
func (a *API) enforceCSRFAnyMethod(w http.ResponseWriter, r *http.Request) bool {
	// Bearer-token callers are not cookie-driven and cannot be CSRF'd.
	if hasTokenAuthHeader(r) {
		return true
	}
	// Only the cookie-session path needs the check; if there is no session cookie the
	// request is not session-authenticated and other auth (or rejection) applies.
	if _, err := r.Cookie(a.browserSessionCookieName()); err != nil {
		return true
	}
	cookie, err := r.Cookie(csrfCookieName)
	header := r.Header.Get(csrfHeaderName)
	if err != nil || cookie.Value == "" || header == "" ||
		!crypto.ConstantTimeEqual([]byte(cookie.Value), []byte(header)) {
		a.writeProblem(w, problem.New(http.StatusForbidden, "missing or invalid CSRF token"))
		return false
	}
	return true
}

// Both token transports take precedence over browser session credentials.
func hasTokenAuthHeader(r *http.Request) bool {
	return r.Header.Get("Authorization") != "" || strings.TrimSpace(r.Header.Get("X-Vault-Token")) != ""
}

func (a *API) sessionFrom(r *http.Request) (auth.Session, bool) {
	sess, ok, err := a.sessionLookup(r)
	return sess, ok && err == nil
}

// sessionLookup is sessionFrom that also reports a datastore that could not
// answer (store.IsUnavailable or store.IsBusy), so the caller can answer a
// retryable 503 instead of treating a valid session as signed out. Every other
// failure is a missing or refused session, as before: fail closed.
func (a *API) sessionLookup(r *http.Request) (auth.Session, bool, error) {
	c, err := r.Cookie(a.browserSessionCookieName())
	if err != nil {
		return auth.Session{}, false, nil
	}
	datastore := func(err error) error {
		if store.IsUnavailable(err) || store.IsBusy(err) {
			return err
		}
		return nil
	}
	sess, err := a.auth.Sessions.VerifyContext(r.Context(), c.Value)
	if err != nil {
		return auth.Session{}, false, datastore(err)
	}
	if sess.Source == "local" {
		if a.localSignIn == nil || a.store == nil {
			return auth.Session{}, false, nil
		}
		allowed, err := a.store.LocalBrowserAuthority(r.Context(), sess.TenantID, sess.Subject, sess.LocalPolicyID, sess.LocalPasskeyID)
		if err != nil || !allowed {
			return auth.Session{}, false, datastore(err)
		}
	}
	if sess.Source == providerWorkSource {
		// Checked on every request, so that the customer's end takes effect at once.
		if _, open, err := a.providerWork(r.Context(), sess.TenantID, sess.ProviderWorkID); err != nil || !open {
			return auth.Session{}, false, datastore(err)
		}
	}
	if a.store != nil && sess.TenantID != "" && sess.Subject != "" {
		denied, err := a.store.MemberOffboardStatus(r.Context(), sess.TenantID, sess.Subject)
		if err != nil || denied {
			return auth.Session{}, false, datastore(err)
		}
	}
	return sess, true, nil
}

func (a *API) setTransientCookie(w http.ResponseWriter, name, value string) {
	// OIDC returns by top-level GET, so Lax preserves its correlation cookies.
	// SAML POST binding needs None on its HTTPS correlation/return cookies; Lax
	// drops them on the cross-site ACS POST. None requires Secure in browsers.
	// Plaintext development keeps Lax and cannot support cross-site SAML POST.
	sameSite := http.SameSiteLaxMode
	if a.auth.Secure && (name == samlStateCookieName || name == samlRequestIDCookieName || name == samlReturnCookie0 || name == samlReturnCookie1 ||
		name == samlLogoutStateCookieName || name == samlLogoutRequestIDCookieName || name == samlLogoutBindingCookieName) {
		sameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- short-lived HttpOnly correlation cookies; None is limited to Secure SAML POST state, not authenticated session cookies (CWE-1004)
		Name: name, Value: value, Path: "/", HttpOnly: true,
		Secure: a.auth.Secure, SameSite: sameSite, MaxAge: 600,
	})
}

func (a *API) setSessionCookie(w http.ResponseWriter, value string) {
	// SameSite=Strict on the session cookie: the browser never attaches it to a
	// cross-site request, which (with the double-submit CSRF token) is the SEC-007
	// hardening. The post-login redirect is same-site (this server's /), so Strict
	// does not break the flow.
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the deployment's TLS mode from config, and the CSRF cookie is deliberately script-readable double-submit (SEC-007) (CWE-1004)
		Name: a.browserSessionCookieName(), Value: value, Path: "/", HttpOnly: true,
		Secure: a.auth.Secure, SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(12 * time.Hour),
	})
}

// browserSessionCookieName preserves the browser-enforced __Host- prefix whenever
// TLS is active. The explicitly guarded plaintext development mode cannot use that
// prefix: browsers reject __Host- cookies unless Secure is present. Use a distinct
// non-prefixed name there so local OIDC remains testable without weakening the TLS
// cookie contract or accepting both cookie names in one deployment mode.
func (a *API) browserSessionCookieName() string {
	if a.auth != nil && a.auth.Secure {
		return sessionCookieName
	}
	return devSessionCookieName
}

// setCSRFCookie sets the double-submit CSRF token cookie. It is intentionally NOT
// HttpOnly so the SPA can read it and echo it in the X-CSRF-Token header; that is
// safe because the token is not a credential on its own (a session cookie is still
// required) and a cross-site attacker cannot read it (SameSite=Strict + same-origin
// script access only). SEC-007.
func (a *API) setCSRFCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the deployment's TLS mode from config, and the CSRF cookie is deliberately script-readable double-submit (SEC-007) (CWE-1004)
		Name: csrfCookieName, Value: value, Path: "/", HttpOnly: false,
		Secure: a.auth.Secure, SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(12 * time.Hour),
	})
}

func (a *API) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the deployment's TLS mode from config, and the CSRF cookie is deliberately script-readable double-submit (SEC-007) (CWE-1004)
		Name: name, Value: "", Path: "/", HttpOnly: true,
		Secure: a.auth.Secure, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}

// allowLDAPAccount applies the per-account failed-bind budget to the LDAP login
// and password-change routes (C0313).
func (a *API) allowLDAPAccount(w http.ResponseWriter, username string) bool {
	ok, retryAfter := a.ldapAccounts.allow(username)
	if !ok {
		// A per-account lock after repeated wrong passwords, not a tenant rate
		// limit: it refuses the right password too until it expires.
		minutes := int(math.Ceil(retryAfter.Minutes()))
		if minutes < 1 {
			minutes = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
		slog.Warn("ldap sign-in refused", slog.String("username", logSafeName(username)), slog.String("reason", "account locked after repeated failed sign-ins"))
		a.writeProblem(w, problem.New(http.StatusTooManyRequests,
			fmt.Sprintf("too many failed sign-ins for this account; it is locked for %d more minutes, even with the right password", minutes)))
	}
	return ok
}

// logSafeName bounds a caller-supplied account name for the operator log and
// drops control characters so it cannot forge log lines.
func logSafeName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	if len(name) > 256 {
		name = name[:256]
	}
	return name
}

// refuseOIDCSignIn ends an OIDC sign-in that did not finish. The browser goes back
// to the sign-in page; the reason goes to the server log.
func (a *API) refuseOIDCSignIn(w http.ResponseWriter, r *http.Request, status int, detail string, cause error, returnTo string) {
	var netErr net.Error
	if errors.As(cause, &netErr) && netErr.Timeout() {
		cause = fmt.Errorf("%w; check that this server may reach the identity provider (on Kubernetes, networkPolicy.egress.extra)", cause)
	}
	a.refuseBrowserSignIn(w, r, "oidc", status, detail, cause, "sign_in_refused", returnTo,
		preLoginCookieName, stateCookieName, nonceCookieName, pkceCookieName)
}

// refuseVerifiedSignIn ends a sign-in of someone the login method did verify, but who
// gets no session here: their access was removed, or their account signs in another way.
// A browser returns to the sign-in page, which says so; an API caller keeps the exact
// problem.
func (a *API) refuseVerifiedSignIn(w http.ResponseWriter, r *http.Request, claims auth.Claims, err error, returnTo string, clear ...string) {
	if !prefersLoginRecoveryPage(r) {
		a.writeError(w, err)
		return
	}
	code := "sign_in_refused"
	switch {
	case errors.Is(err, store.ErrTenantMemberOffboarded):
		code = "access_removed"
	case errors.Is(err, errOtherSignInMethod):
		code = "other_sign_in_method"
	}
	a.refuseBrowserSignIn(w, r, claims.Method, http.StatusForbidden, "no session for this user",
		fmt.Errorf("%w (subject %s)", err, logSafeName(claims.Subject)), code, returnTo, clear...)
}

// refuseBrowserSignIn answers a refused single sign-on return. The reason goes
// to the operator log. A browser lands on the console's sign-in page with an
// explanation instead of a raw problem document; an API caller keeps the
// problem response.
func (a *API) refuseBrowserSignIn(w http.ResponseWriter, r *http.Request, method string, status int, detail string, cause error, code, returnTo string, clear ...string) {
	attrs := []any{slog.String("method", method), slog.String("refusal", detail)}
	if cause != nil {
		attrs = append(attrs, slog.String("reason", cause.Error()))
	}
	if code == "tenant_access_not_configured" {
		attrs = append(attrs, slog.String("fix", "map this user to a tenant in auth."+method+
			".tenant_mappings (by subject, group or claim) in the configuration file; see the identity provider guide"))
	}
	slog.Warn("browser sign-in refused", attrs...)
	if prefersLoginRecoveryPage(r) {
		for _, name := range clear {
			a.clearCookie(w, name)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		recovery := "/login?error=" + url.QueryEscape(code)
		if returnTo != "" {
			recovery += "&return_to=" + url.QueryEscape(returnTo)
		}
		http.Redirect(w, r, recovery, http.StatusSeeOther)
		return
	}
	if status == http.StatusForbidden {
		a.writeProblem(w, problem.New(status, detail))
		return
	}
	a.writeError(w, errStatus(status, detail))
}

// SPDX-License-Identifier: BUSL-1.1

// Package auth implements authentication for trstctl: OIDC, SAML, and LDAP browser
// login, session issuance, and scoped API tokens (CI/CD). All cryptography routes
// through the internal/crypto boundary (AN-3): JWS/JWKS via internal/crypto/jose,
// SAML XML signature verification via internal/crypto/samlsp, and hashing/RNG via
// internal/crypto. Nothing here is gated: every auth method is in the
// core build.
package auth

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Claims are the verified, relevant fields of an OIDC id_token.
type Claims struct {
	Subject string
	SID     string
	// Name is the person's display name as the provider gave it, or "".
	Name string
	// SAMLNameID and SAMLSessionIndex come only from a verified SAML assertion
	// (A78): the NameID even when subject_attribute overrides Subject, and the
	// AuthnStatement's SessionIndex, so sign-out can name the IdP session.
	SAMLNameID       string
	SAMLSessionIndex string
	// SAMLAssertionID is the verified assertion's ID (C0292), for single use.
	SAMLAssertionID string
	Email           string
	Issuer          string
	// Method is the browser login method that verified these claims: "oidc",
	// "saml", "ldap", "kerberos" or "ntlm" (C0065). LoginSource maps it to
	// the source a member record is bound to.
	Method    string
	Audience  string
	Nonce     string
	ExpiresAt int64
	IssuedAt  int64
	// Tenant is the value of the verifier's configured tenant claim
	// (OIDCVerifier.TenantClaim), extracted from the id_token during Verify, or ""
	// when no tenant claim is configured or the token does not carry it. It is the
	// per-user → tenant mapping input the served login uses to scope a session to the
	// right tenant (TENANT-004 / RED-004) instead of collapsing every user to one
	// DefaultTenant. The claim's value is read out of the verified payload so the JWT
	// is parsed in exactly one place (AN-3: JOSE stays behind the crypto boundary).
	Tenant string
	// Groups is the value of the verifier's configured groups claim
	// (OIDCVerifier.GroupsClaim), extracted as a string slice when present (a single
	// string is treated as a one-element slice). It lets the served login map an
	// IdP group → tenant/roles when no direct tenant claim is carried.
	Groups []string
	// AuthTime is when the person last authenticated, as the sign-in proved
	// it (A277): an OIDC id_token's auth_time, or the moment a directory
	// password was verified. Zero when the sign-in path cannot say.
	AuthTime int64
	// GroupsPresent says the answer carried the groups claim at all.
	GroupsPresent bool
	// Hold is set when the source of this sign-in can be asked again.
	Hold *ProviderHold
}

type idTokenClaims struct {
	Iss   string `json:"iss"`
	Aud   any    `json:"aud"` // string or []string per OIDC
	Sub   string `json:"sub"`
	SID   string `json:"sid"`
	Email string `json:"email"`
	Name  string `json:"name"`
	// PreferredUsername names the person when the provider sends no name.
	PreferredUsername string `json:"preferred_username"`
	Nonce             string `json:"nonce"`
	Exp               int64  `json:"exp"`
	Iat               int64  `json:"iat"`
	// Nbf/Jti are validated (GAP-002/003) when present; not surfaced in Claims.
	Nbf int64  `json:"nbf"`
	Jti string `json:"jti"`
	// AuthTime is when the person last authenticated at the provider; a
	// provider MUST send it when max_age was requested (OIDC Core 3.1.2.1).
	AuthTime int64 `json:"auth_time"`
}

// TokenKeys verifies a compact JWS with an identity provider's signing keys and
// returns its payload.
type TokenKeys interface {
	Verify(token string) ([]byte, error)
}

// OIDCVerifier verifies id_tokens from a configured provider.
type OIDCVerifier struct {
	Issuer   string
	ClientID string
	Keys     TokenKeys
	Now      func() time.Time
	// TenantClaim, when set, names the id_token claim whose value scopes the
	// authenticated user to a tenant (e.g. "tenant", "org_id", "https://trstctl/tenant").
	// Verify extracts it into Claims.Tenant. Empty means no tenant claim is read (the
	// caller maps by subject/groups or falls back to a default).
	TenantClaim string
	// GroupsClaim, when set, names the id_token claim carrying the user's group
	// memberships (a JSON string or array of strings), extracted into Claims.Groups
	// for an IdP-group → tenant/role mapping. Empty means groups are not read.
	GroupsClaim string
}

func (v OIDCVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify checks an id_token's signature (against the provider JWKS) and its
// issuer, audience, expiry, and nonce, returning the claims.
func (v OIDCVerifier) Verify(rawIDToken, expectedNonce string) (Claims, error) {
	c, payload, err := v.verified(rawIDToken)
	if err != nil {
		return Claims{}, err
	}
	// The nonce is mandatory: an empty expected nonce is a rejection, not a skip
	// (closing the replay window). The token must carry a nonce that matches.
	if expectedNonce == "" {
		return Claims{}, fmt.Errorf("auth: id_token verification requires a nonce")
	}
	if c.Nonce != expectedNonce {
		return Claims{}, fmt.Errorf("auth: id_token nonce mismatch")
	}
	return v.claims(c, payload)
}

// VerifyRefreshed checks an id_token that a refresh returned. It carries no
// nonce of a sign-in (OpenID Connect Core 12.2); everything else must hold.
func (v OIDCVerifier) VerifyRefreshed(rawIDToken string) (Claims, error) {
	c, payload, err := v.verified(rawIDToken)
	if err != nil {
		return Claims{}, err
	}
	return v.claims(c, payload)
}

// UserinfoClaims reads the answer of a userinfo endpoint. It is not signed: its
// authority is the https connection to the address the provider publishes.
func (v OIDCVerifier) UserinfoClaims(body io.Reader) (Claims, error) {
	payload, err := io.ReadAll(body)
	if err != nil {
		return Claims{}, fmt.Errorf("auth: userinfo answer: %w", err)
	}
	var c idTokenClaims
	if err := json.Unmarshal(payload, &c); err != nil || c.Sub == "" {
		return Claims{}, fmt.Errorf("auth: userinfo answer names no subject")
	}
	c.Iss = v.Issuer
	return v.claims(c, payload)
}

// verified checks everything about an id_token but its nonce.
func (v OIDCVerifier) verified(rawIDToken string) (idTokenClaims, []byte, error) {
	payload, err := v.Keys.Verify(rawIDToken)
	if err != nil {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token signature: %w", err)
	}
	var c idTokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token claims: %w", err)
	}
	if c.Iss != v.Issuer {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token issuer %q is not %q", c.Iss, v.Issuer)
	}
	if c.Sub == "" {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token missing subject")
	}
	if !audienceMatches(c.Aud, v.ClientID) {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token audience does not include %q", v.ClientID)
	}
	now := v.now().Unix()
	// Temporal validity (GAP-002/003), with a small clock-skew leeway so a benign
	// clock difference between the IdP and trstctl does not reject a valid token:
	//   - exp: the token must not have expired (mandatory; a token with no exp is
	//     rejected because an OIDC id_token MUST carry one);
	//   - nbf: when present, the token must not be used before its not-before;
	//   - iat: when present, it must not be implausibly in the future (a token issued
	//     "later than now+leeway" indicates a forged/мis-clocked issuer).
	const leeway = 60 // seconds
	if c.Exp == 0 {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token missing exp")
	}
	if c.Exp+leeway <= now {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token has expired")
	}
	if c.Nbf != 0 && now+leeway < c.Nbf {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token is not yet valid (nbf)")
	}
	if c.Iat == 0 {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token missing iat")
	}
	if c.Iat > now+leeway {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token issued in the future (iat)")
	}
	// A277: an authentication time in the future is a forged or mis-clocked
	// token, never a fresh sign-in.
	if c.AuthTime > now+leeway {
		return idTokenClaims{}, nil, fmt.Errorf("auth: id_token authenticated in the future (auth_time)")
	}
	return c, payload, nil
}

func (v OIDCVerifier) claims(c idTokenClaims, payload []byte) (Claims, error) {
	if ReservedSubject(c.Sub) {
		return Claims{}, ErrReservedSubject
	}
	out := Claims{
		Subject: c.Sub, SID: c.SID, Email: c.Email, Name: displayName(c.Name, c.PreferredUsername), Issuer: c.Iss, Audience: v.ClientID, Method: "oidc",
		Nonce: c.Nonce, ExpiresAt: c.Exp, IssuedAt: c.Iat, AuthTime: c.AuthTime,
	}
	// Per-user → tenant mapping inputs (TENANT-004): extract the configured tenant /
	// groups claims out of the SAME verified payload (no second JWT parse, AN-3). A
	// missing claim yields the zero value, which the caller maps/rejects.
	if v.TenantClaim != "" || v.GroupsClaim != "" {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(payload, &raw); err != nil {
			return Claims{}, fmt.Errorf("auth: id_token claims: %w", err)
		}
		if v.TenantClaim != "" {
			out.Tenant = stringClaim(raw[v.TenantClaim])
		}
		if v.GroupsClaim != "" {
			_, out.GroupsPresent = raw[v.GroupsClaim]
			out.Groups = stringsClaim(raw[v.GroupsClaim])
		}
	}
	return out, nil
}

// stringClaim decodes a JSON claim value as a string. A non-string (number,
// object, absent) yields "".
func stringClaim(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

// stringsClaim decodes a JSON claim value as a slice of strings, accepting either
// a JSON array of strings or a single string (treated as a one-element slice).
func stringsClaim(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr
	}
	if s := stringClaim(raw); s != "" {
		return []string{s}
	}
	return nil
}

func audienceMatches(aud any, clientID string) bool {
	switch a := aud.(type) {
	case string:
		return a == clientID
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

// AuthCodeURL builds an OIDC authorization-code request URL for redirecting the
// user agent to the provider. PKCE-S256 is mandatory: callers must provide the
// S256 challenge derived from a verifier stored in the pre-login state. Some providers put
// a claim into the token only for a scope of its own, which moreScopes asks for.
func AuthCodeURL(authEndpoint, clientID, redirectURI, state, nonce, pkceChallenge string, moreScopes ...string) (string, error) {
	if pkceChallenge == "" {
		return "", fmt.Errorf("auth: PKCE S256 code_challenge is required")
	}
	scopes := []string{"openid", "email", "profile"}
	for _, scope := range moreScopes {
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkceChallenge)
	q.Set("code_challenge_method", PKCEChallengeMethodS256)
	return authEndpoint + "?" + q.Encode(), nil
}

// ReauthenticationCodeURL is AuthCodeURL for a fresh sign-in (A277):
// prompt=login and max_age=0 ask the provider to authenticate the person
// again rather than reuse its session, and a provider asked for max_age MUST
// return auth_time, which the callback then checks.
func ReauthenticationCodeURL(authEndpoint, clientID, redirectURI, state, nonce, pkceChallenge string, moreScopes ...string) (string, error) {
	u, err := AuthCodeURL(authEndpoint, clientID, redirectURI, state, nonce, pkceChallenge, moreScopes...)
	if err != nil {
		return "", err
	}
	return u + "&" + url.Values{"prompt": {"login"}, "max_age": {"0"}}.Encode(), nil
}

// ReservedSubjectPrefix starts the names of the control plane's own system
// actors. An identity source must never supply a subject that carries it (C0448).
const ReservedSubjectPrefix = "trstctl:"

// ErrReservedSubject is returned when an identity source supplies a subject
// that starts with ReservedSubjectPrefix.
var ErrReservedSubject = fmt.Errorf("auth: subject starts with the reserved %q prefix", ReservedSubjectPrefix)

// ReservedSubject reports whether subject is in the control plane's reserved
// system-actor namespace.
func ReservedSubject(subject string) bool {
	return strings.HasPrefix(strings.TrimSpace(subject), ReservedSubjectPrefix)
}

func displayName(name, preferred string) string {
	if name != "" {
		return name
	}
	return preferred
}

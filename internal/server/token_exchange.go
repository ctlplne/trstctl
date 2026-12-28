// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/authmethod"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// OAuth 2.0 Token Exchange (RFC 8693, M4). A workload posts the JWT its
// platform gave it — a Kubernetes projected service-account token, a CI
// provider's id_token — to POST /oauth2/token and receives a JWT-SVID for its
// SPIFFE ID that lives five minutes, names the requested audience and carries
// the scopes its login method grants (or fewer, if it asks for fewer). The
// subject token is verified by the tenant's configured machine-login method for
// its issuer and is single-use: presenting it again is refused. The JWT-SVID is
// signed by the SPIFFE JWT key in the isolated signer, so relying parties verify
// it offline against GET /oauth2/jwks. Every exchange is recorded as
// token.exchanged.

const (
	tokenExchangeGrant   = "urn:ietf:params:oauth:grant-type:token-exchange" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	tokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"            // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	tokenTypeIDToken     = "urn:ietf:params:oauth:token-type:id_token"       // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	tokenExchangeTTL     = 5 * time.Minute
	tokenExchangeMaxBody = 64 << 10
	// tokenExchangeMaxClients bounds the per-client limiter's table (M4-L6).
	tokenExchangeMaxClients = 10000
	// tokenExchangeEndpointFactor sizes the route-wide bucket as this many
	// clients' worth of requests (C0486).
	tokenExchangeEndpointFactor = 50
	// tokenTypeAccessToken asks for an RFC 9068 JWT access token (M4-L3).
	tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
)

type oauthError struct {
	status int
	code   string
	detail string
	// retryAfter, when set, is sent as Retry-After (M4-L2).
	retryAfter time.Duration
}

func (e *oauthError) Error() string { return e.code + ": " + e.detail }

func oauthFail(status int, code, detail string) *oauthError {
	return &oauthError{status: status, code: code, detail: detail}
}

// tokenExchangeHandler serves POST /oauth2/token.
func (s *Server) tokenExchangeHandler(methods func(string) []authmethod.Method) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		// M4-L6: each client address's requests are bounded before the
		// subject token is read, so no one client can keep the verifier busy.
		if sp := s.spiffeForExchange(); sp != nil && sp.exchangeLimiter != nil {
			wait, ok := sp.exchangeLimiter.allow(clientLimiterKey(netsec.ClientIP(r)), time.Now())
			if ok && sp.exchangeEndpoint != nil {
				wait, ok = sp.exchangeEndpoint.allow("endpoint", time.Now())
			}
			if !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "temporarily_unavailable",
					"error_description": "too many token requests from this client; retry after the Retry-After interval"})
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, tokenExchangeMaxBody)
		out, err := s.exchangeToken(r, methods)
		if err != nil {
			var oe *oauthError
			if !errors.As(err, &oe) {
				oe = oauthFail(http.StatusServiceUnavailable, "temporarily_unavailable", "the exchange could not be completed")
			}
			if oe.retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(oe.retryAfter.Seconds()))))
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(oe.status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": oe.code, "error_description": oe.detail})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out) // #nosec G117 -- the token endpoint's response is the issued token, returned once to the caller that proved the subject token (CWE-200)
	})
}

// tokenExchangeJWKSHandler serves GET /oauth2/jwks: the public key the
// exchanged JWT-SVIDs verify against — the SPIFFE surface's tenant's, or with
// ?tenant_id= another tenant the exchange serves (M4-L5).
func (s *Server) tokenExchangeJWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sp := s.spiffeForExchange()
		if sp == nil {
			http.NotFound(w, r)
			return
		}
		tenantID := sp.tenantID
		if asked := r.URL.Query().Get("tenant_id"); asked != "" {
			tenantID = canonicalExchangeTenant(asked)
		}
		ex := s.exchangeForCtx(r.Context(), tenantID)
		if ex == nil {
			http.NotFound(w, r)
			return
		}
		jwks, err := ex.issuer.JWTBundle(r.Context())
		if err != nil {
			http.Error(w, "the JWT bundle is unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_ = json.NewEncoder(w).Encode(jwks)
	})
}

func (s *Server) spiffeForExchange() *spiffeProtocol {
	if s.protocols == nil || s.protocols.spiffe == nil || s.protocols.spiffe.trustDomain == "" {
		return nil
	}
	return s.protocols.spiffe
}

type tokenExchangeResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int    `json:"expires_in"`
	Scope           string `json:"scope,omitempty"`
}

func (s *Server) exchangeToken(r *http.Request, methods func(string) []authmethod.Method) (tokenExchangeResponse, error) {
	if err := r.ParseForm(); err != nil {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_request", "the request must be a form")
	}
	form := r.PostForm
	if form.Get("grant_type") != tokenExchangeGrant {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "unsupported_grant_type", "only token exchange is supported")
	}
	tenantID := canonicalExchangeTenant(strings.TrimSpace(r.Header.Get("X-Tenant-ID")))
	subject := form.Get("subject_token")
	if tenantID == "" || subject == "" {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_request", "X-Tenant-ID and subject_token are required")
	}
	if t := form.Get("subject_token_type"); t != tokenTypeJWT && t != tokenTypeIDToken {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_request", "subject_token_type must be a JWT or an id_token")
	}
	issued := tokenTypeJWT
	switch t := form.Get("requested_token_type"); t {
	case "", tokenTypeJWT:
	case tokenTypeAccessToken:
		// M4-L3: an RFC 9068 JWT access token, for a resource server that
		// accepts OAuth access tokens rather than JWT-SVIDs.
		issued = tokenTypeAccessToken
	default:
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_request", "requested_token_type must be a JWT or an access token")
	}
	audience := form["audience"]
	if len(audience) == 0 {
		audience = form["resource"]
	}
	if len(audience) == 0 || slices.Contains(audience, "") {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_target", "name the audience the token is for")
	}
	sp, ex := s.spiffeForExchange(), s.exchangeForCtx(r.Context(), tenantID)
	if sp == nil || ex == nil || methods == nil || s.store == nil || s.orch == nil {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_request", "token exchange is not configured for this tenant")
	}
	// An access token names its issuer (RFC 9068 requires iss), and a relying
	// party finds the issuer's keys from its published metadata.
	if issued == tokenTypeAccessToken && sp.oidcIssuer(tenantID) == "" {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_request",
			"access tokens need this tenant's published issuer: set protocols.spiffe.oidc_issuer_url")
	}
	opaque, err := opaqueAccessTokenFor(sp, issued, audience)
	if err != nil {
		return tokenExchangeResponse{}, err
	}
	disabled, err := s.store.DisabledMachineAuthMethods(r.Context(), tenantID)
	if err != nil {
		return tokenExchangeResponse{}, oauthFail(http.StatusServiceUnavailable, "temporarily_unavailable", "the exchange could not be completed")
	}
	configured := methods(tenantID)
	available := make([]authmethod.Method, 0, len(configured))
	for _, candidate := range configured {
		if !disabled[candidate.Name()] {
			available = append(available, candidate)
		}
	}
	candidates, issuer := exchangeMethodsFor(available, []byte(subject))
	if len(candidates) == 0 {
		// The issuer is unverified here, so only the fact is recorded.
		return tokenExchangeResponse{}, s.refuseExchange(r.Context(), tenantID, "", &authmethod.RejectionError{Claim: "iss"}, "invalid_grant",
			"no login method trusts the subject token's issuer", "")
	}
	// Verify first (no single-use record yet), check the whole request, and
	// record the single use last, so a refused request never uses up the token.
	method, principal, granted, refusedBy, err := authenticateExchange(r.Context(), candidates, []byte(subject))
	if err != nil {
		return tokenExchangeResponse{}, s.refuseExchange(r.Context(), tenantID, refusedBy, err, "invalid_grant",
			"the subject token was not accepted", authmethod.RefusalClass(err))
	}
	rules, prefix := exchangeAudiencesOf(method)
	if ok, asked := authmethod.AudiencesAllowed(rules, prefix, principal, audience); !ok {
		refused := &authmethod.RejectionError{Issuer: issuer, Subject: principal, Claim: "exchange_audiences"}
		return tokenExchangeResponse{}, s.refuseExchange(r.Context(), tenantID, method.Name(), refused, "invalid_target",
			fmt.Sprintf("this job may not ask for the audience %q: ask for one that its login method gives it", asked), "")
	}
	scopes := granted
	if requested := strings.Fields(form.Get("scope")); len(requested) > 0 {
		scopes = nil
		for _, scope := range requested {
			if slices.Contains(granted, scope) && !slices.Contains(scopes, scope) {
				scopes = append(scopes, scope)
			}
		}
		if len(scopes) == 0 {
			return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_scope", "none of the requested scopes is granted")
		}
	}
	key, keyExpiry, err := authmethod.UseKey([]byte(subject))
	if err != nil {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_grant", "the subject token was not accepted")
	}
	spiffeID := exchangeSPIFFEID(ex.trustDomain, method.Name(), principal)
	jti := uuid.NewString()
	expires := time.Now().UTC().Add(tokenExchangeTTL).Truncate(time.Second)
	claims := map[string]any{
		"jti": jti, "scope": strings.Join(scopes, " "),
		"act": map[string]any{"sub": principal, "iss": issuer},
	}
	if published := sp.oidcIssuer(tenantID); published != "" {
		// N5: the tenant's published OpenID issuer, which a cloud trusts.
		claims["iss"] = published
	}
	var token string
	switch {
	case opaque:
		// M4-L3: a reference only this tenant's key opens; the resource
		// server introspects it.
		token, err = s.sealOpaqueAccessToken(r.Context(), ex, opaqueAccessTokenClaims{
			Iss: sp.oidcIssuer(tenantID), Sub: spiffeID, ClientID: spiffeID, Aud: audience, Scope: strings.Join(scopes, " "),
			Iat: expires.Add(-tokenExchangeTTL).Unix(), Exp: expires.Unix(), JTI: jti,
		})
	case issued == tokenTypeAccessToken:
		// RFC 9068: the client is the workload itself, named by its SPIFFE ID.
		claims["client_id"] = spiffeID
		token, err = ex.issuer.SignJWTAccessToken(r.Context(), spiffeID, audience, tokenExchangeTTL, claims)
	default:
		token, err = ex.issuer.SignJWTSVIDWithClaims(r.Context(), spiffeID, audience, tokenExchangeTTL, claims)
	}
	if err != nil {
		return tokenExchangeResponse{}, err
	}
	// M4-L4: the replay record and audited event share the final method and
	// member admission decision. The signed token stays private until commit.
	allowed, err := s.orch.RecordTokenExchangeAdmitted(r.Context(), tenantID, method.Name(), principal,
		key, keyExpiry, machineCredentialUseLimit(s.machineCredentialUseLimit), exchangeUsesOf(method), projections.TokenExchanged{
			Method: method.Name(), Principal: principal, SPIFFEID: spiffeID, Audience: audience, Scopes: scopes,
			JTI: jti, ExpiresAt: expires, SubjectTokenDigest: crypto.SHA256Hex([]byte(subject)), IssuedTokenType: issued, Opaque: opaque,
		})
	var full *store.SingleUseLimitError
	if errors.As(err, &full) {
		oe := oauthFail(http.StatusTooManyRequests, "temporarily_unavailable",
			"this tenant's single-use token records are at their limit; retry after the Retry-After interval")
		oe.retryAfter = max(time.Until(full.RetryAt), time.Second)
		return tokenExchangeResponse{}, oe
	}
	if errors.Is(err, store.ErrMachineAuthMethodDisabled) || errors.Is(err, store.ErrTenantMemberOffboarded) {
		return tokenExchangeResponse{}, oauthFail(http.StatusBadRequest, "invalid_grant", "the subject token was not accepted")
	}
	if err != nil {
		return tokenExchangeResponse{}, err
	}
	if !allowed {
		detail := "the subject token was already used"
		if uses := exchangeUsesOf(method); uses > 1 {
			detail = fmt.Sprintf("the subject token has made its %d exchanges", uses)
		}
		used := &authmethod.RejectionError{Issuer: issuer, Subject: principal, Claim: "jti"}
		return tokenExchangeResponse{}, s.refuseExchange(r.Context(), tenantID, method.Name(), used, "invalid_grant", detail, "")
	}
	return tokenExchangeResponse{
		AccessToken: token, IssuedTokenType: issued, TokenType: "Bearer",
		ExpiresIn: int(tokenExchangeTTL / time.Second), Scope: strings.Join(scopes, " "),
	}, nil
}

// exchangeMethodsFor picks the JWT-family login methods whose issuer the subject
// token names. The unverified issuer only selects; a method then verifies. Two
// platforms can name themselves alike, so each method of the name is a candidate.
func exchangeMethodsFor(methods []authmethod.Method, token []byte) ([]authmethod.Method, string) {
	parts := bytes.Split(token, []byte("."))
	if len(parts) != 3 {
		return nil, ""
	}
	payload := make([]byte, base64.RawURLEncoding.DecodedLen(len(parts[1])))
	n, err := base64.RawURLEncoding.Decode(payload, parts[1])
	if err != nil {
		return nil, ""
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(payload[:n], &claims) != nil || claims.Iss == "" {
		return nil, ""
	}
	var out []authmethod.Method
	for _, m := range methods {
		if jwtMethodIssuer(m) == claims.Iss {
			out = append(out, m)
		}
	}
	return out, claims.Iss
}

// authenticateExchange verifies the token with the candidate whose keys and bounds
// accept it. refusedBy names the last candidate that did not, for the audit record.
func authenticateExchange(ctx context.Context, candidates []authmethod.Method, token []byte) (
	method authmethod.Method, principal string, granted []string, refusedBy string, err error,
) {
	for _, candidate := range candidates {
		guardless := withReplayGuard(candidate, nil)
		if principal, granted, err = guardless.Authenticate(ctx, token); err == nil {
			return guardless, principal, granted, "", nil
		}
		refusedBy = candidate.Name()
	}
	return nil, "", nil, refusedBy, err
}

func jwtMethodIssuer(m authmethod.Method) string {
	switch v := m.(type) {
	case authmethod.OIDCMethod:
		return v.Issuer
	case authmethod.JWTMethod:
		return v.Issuer
	case authmethod.KubernetesSATMethod:
		return v.Issuer
	case authmethod.GCPMethod:
		return v.Issuer
	case authmethod.AzureMethod:
		return v.Issuer
	default:
		return ""
	}
}

// exchangeUsesOf is how many exchanges one subject token of the method may
// make before it expires (M4-L4): its exchange_uses, at least one.
func exchangeUsesOf(m authmethod.Method) int {
	uses := 0
	switch v := m.(type) {
	case authmethod.OIDCMethod:
		uses = v.ExchangeUses
	case authmethod.JWTMethod:
		uses = v.ExchangeUses
	case authmethod.KubernetesSATMethod:
		uses = v.ExchangeUses
	case authmethod.GCPMethod:
		uses = v.ExchangeUses
	case authmethod.AzureMethod:
		uses = v.ExchangeUses
	}
	return max(uses, 1)
}

// exchangeAudiencesOf is the method's limit on audiences and its principal prefix.
func exchangeAudiencesOf(m authmethod.Method) ([]authmethod.AudienceRule, string) {
	switch v := m.(type) {
	case authmethod.OIDCMethod:
		return v.ExchangeAudiences, v.PrincipalPrefix
	case authmethod.JWTMethod:
		return v.ExchangeAudiences, v.PrincipalPrefix
	case authmethod.KubernetesSATMethod:
		return v.ExchangeAudiences, ""
	case authmethod.GCPMethod:
		return v.ExchangeAudiences, ""
	case authmethod.AzureMethod:
		return v.ExchangeAudiences, ""
	default:
		return nil, ""
	}
}

// withReplayGuard sets (or, with nil, clears) a method's durable single-use
// guard. The exchange verifies with none and records the use itself, last.
func withReplayGuard(m authmethod.Method, guard authmethod.ReplayGuard) authmethod.Method {
	switch v := m.(type) {
	case authmethod.OIDCMethod:
		v.Guard = guard
		return v
	case authmethod.JWTMethod:
		v.Guard = guard
		return v
	case authmethod.KubernetesSATMethod:
		v.Guard = guard
		return v
	case authmethod.GCPMethod:
		v.Guard = guard
		return v
	case authmethod.AzureMethod:
		v.Guard = guard
		return v
	default:
		return m
	}
}

// refuseExchange audits a refused exchange as a refused login is and answers
// with code and the record's reference. An exchange whose refusal cannot
// be recorded answers as unavailable.
func (s *Server) refuseExchange(ctx context.Context, tenantID, method string, reason error, code, detail, class string) error {
	reference, err := authmethod.RecordRejection(ctx, brokerAuditor(s.log), tenantID, method, reason)
	if err != nil {
		slog.WarnContext(ctx, "token exchange: could not record a refusal", slog.String("error", err.Error()))
		return oauthFail(http.StatusServiceUnavailable, "temporarily_unavailable", "the exchange could not be completed")
	}
	return oauthFail(http.StatusBadRequest, code, auditsink.RefusalSentence(detail, class, reference))
}

// exchangeSPIFFEID is the workload's SPIFFE ID: a Kubernetes service account
// maps to /ns/<namespace>/sa/<name>; any other principal to
// /machine/<method>/<principal>, written by crypto.SPIFFESubjectPath.
func exchangeSPIFFEID(trustDomain, method, principal string) string {
	if method == "kubernetes" {
		if rest, ok := strings.CutPrefix(principal, "system:serviceaccount:"); ok {
			if ns, sa, ok := strings.Cut(rest, ":"); ok && ns != "" && sa != "" && !strings.Contains(sa, ":") {
				return "spiffe://" + trustDomain + "/ns/" + crypto.SPIFFESubjectPath(ns) + "/sa/" + crypto.SPIFFESubjectPath(sa)
			}
		}
	}
	return "spiffe://" + trustDomain + "/machine/" + crypto.SPIFFESubjectPath(method) + "/" + crypto.SPIFFESubjectPath(principal)
}

// exchangeRequestsPerMinute is the configured per-client limit, or the default.
func exchangeRequestsPerMinute(cfg config.SPIFFEProtocol) int {
	if cfg.ExchangeRequestsPerMinute <= 0 {
		return config.DefaultExchangeRequestsPerMinute
	}
	return cfg.ExchangeRequestsPerMinute
}

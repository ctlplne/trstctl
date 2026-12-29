// SPDX-License-Identifier: BUSL-1.1

// This file wires the served OIDC browser-login + session + per-user → tenant
// mapping (EXC-WIRE-01) into the control-plane composition, closing the served-vs-
// library gap behind SEC-001 / WIRE-001 / SURFACE-002 / TENANT-004 and the RED-004
// "loaded gun". Until now the OIDC code flow, id_token verification, the session
// cookie, and the tenant mapper were library-complete (internal/auth) but
// api.WithAuth was never called by the served binary — every /auth/* route 404'd
// and the browser login was dead. Build now constructs api.WithAuth from config so
// the running binary serves /auth/login → /auth/callback → an HttpOnly+SameSite
// session cookie that authorizes API calls under the SAME RBAC + RLS tenant scoping
// (AN-1) as an API token. The signer/crypto boundaries are untouched: id_token
// verification routes through internal/auth (JOSE behind AN-3) and the session HMAC
// secret is loaded as []byte, never logged.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// maxTokenResponseBytes bounds the IdP token-endpoint response we read, so a
// misbehaving/compromised endpoint cannot drive unbounded allocation.
const maxTokenResponseBytes = 1 << 20 // 1 MiB

// localSessionTTL is how long a locally signed-in session lives (the same 12
// hours the identity-provider sessions default to).
const localSessionTTL = 12 * time.Hour

type oidcClientSecretSource func(context.Context) ([]byte, error)

// buildOIDCAuth constructs the served OIDC login option from config (EXC-WIRE-01).
// It returns (nil, nil) when OIDC is disabled — the binary then authenticates only
// with scoped API tokens, exactly as before. When enabled it fails closed: a
// misconfigured block (already rejected by config.Validate, but re-checked here so
// Build is safe to call directly) returns an error rather than a half-wired login.
//
// secure marks the session/CSRF/state cookies Secure when the control plane serves
// TLS (so a session cookie is never sent in the clear). httpClient performs the
// code→token exchange (an SSRF-bounded outbound call to the IdP token endpoint); a
// test may inject a loopback-capable client without weakening production.
func buildOIDCAuth(o config.OIDC, secure bool, httpClient *http.Client) (api.Option, error) {
	cfg, err := buildOIDCAuthConfig(o, secure, httpClient, nil, nil)
	if err != nil || cfg == nil {
		return nil, err
	}
	return api.WithAuth(*cfg), nil
}

// browserLoginMethods names the browser login methods that are configured.
func browserLoginMethods(oidcCfg *api.AuthConfig, extra editionseam.TenantAuthConfig) []string {
	var methods []string
	if oidcCfg != nil {
		methods = append(methods, "oidc")
	}
	for _, way := range extra.Ways {
		methods = append(methods, way.Name)
	}
	return methods
}

// withSignInWays adds the licensed sign-in ways to the OIDC configuration. With
// no OIDC the first way's settings carry the sessions.
func withSignInWays(base *api.AuthConfig, ways []api.SignInWay) *api.AuthConfig {
	for _, way := range ways {
		if base == nil {
			first := way.Base
			base = &first
		}
		if base.LoginRedirect == "" {
			base.LoginRedirect = way.Base.LoginRedirect
		}
		if base.Sessions == nil {
			base.Sessions = way.Base.Sessions
		}
	}
	if base != nil {
		base.Ways = ways
	}
	return base
}

// buildBrowserAuthWithDirectory builds the browser login options and also
// returns the licensed SCIM configuration (A73) and the LDAP directory
// writeback configuration (A83) so the composition can attach their workers.
func buildBrowserAuthWithDirectory(d Deps) (options []api.Option, scimConfig *api.SCIMConfig, ldapWritebackConfig *api.LDAPWritebackConfig, err error) {
	if err := requireTenantAuthAttachment(d); err != nil {
		return nil, nil, nil, err
	}
	oidcCfg, err := buildOIDCAuthConfig(d.OIDC, d.SecurityHeaders.TLS, d.AuthHTTPClient, d.Store, d.KEK, d.TenantCrypto)
	if err != nil {
		return nil, nil, nil, err
	}
	var extra editionseam.TenantAuthConfig
	if d.TenantAuthFactory != nil {
		deps := editionseam.TenantAuthDeps{
			Store: d.Store,
			SAML:  d.SAML, LDAP: d.LDAP, Kerberos: d.Kerberos, NTLM: d.NTLM, SCIM: d.SCIM, Secure: d.SecurityHeaders.TLS,
			NewSessionIssuer: func(secret []byte, ttl time.Duration) *auth.SessionIssuer {
				return newBrowserSessionIssuer(secret, ttl, d.Store)
			},
		}
		if d.SAML.Enabled && strings.TrimSpace(d.SAML.SPKeyFile) != "" {
			// A77: the SP's assertion-encryption identity is core-owned sealed
			// material; the enterprise factory only receives bytes it copies.
			certDER, keyPKCS8, err := SAMLEncryptionIdentity(d.SAML.SPKeyFile, d.KEK)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("server: auth.saml.sp_key_file: %w", err)
			}
			defer secret.Wipe(keyPKCS8)
			deps.SAMLEncryptionCertDER, deps.SAMLEncryptionKeyPKCS8 = certDER, keyPKCS8
		}
		extra, err = d.TenantAuthFactory(deps)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	if methods := browserLoginMethods(oidcCfg, extra); len(methods) > 1 && d.Logger != nil {
		d.Logger.Warn("more than one browser login method is enabled: a member record is bound to the method that first signs in, "+
			"so until a member has signed in, another method that can issue the same subject could claim the record (C0065)",
			"methods", strings.Join(methods, ","))
	}
	options = append(options, api.WithRuleRoles(ruleRoles(d)))
	base := withSignInWays(oidcCfg, extra.Ways)
	// Local sign-in rides on the same session issuer the identity providers use,
	// so a cookie it issues verifies whatever is configured. With no identity
	// provider the base config exists only to carry sessions: that is what makes
	// /auth/me and /auth/logout work for a locally signed-in administrator.
	localEnabled := d.AuthLocal.Enabled && d.Store != nil
	if base == nil && localEnabled {
		sessionSecret, err := loadOrCreateNamedSessionSecret("auth.session_secret_file", d.AuthSessionSecretFile)
		if err != nil {
			return nil, nil, nil, err
		}
		base = &api.AuthConfig{
			Sessions: newBrowserSessionIssuer(sessionSecret, localSessionTTL, d.Store),
			Secure:   d.SecurityHeaders.TLS,
		}
	}
	if base != nil {
		// C0065: the login sources a member record can be bound to.
		for _, method := range browserLoginMethods(oidcCfg, extra) {
			if source := auth.LoginSource(method); source != "" && !slices.Contains(base.LoginSources, source) {
				base.LoginSources = append(base.LoginSources, source)
			}
		}
		if d.SignInSource != nil {
			if oidcSource := auth.LoginSource("oidc"); !slices.Contains(base.LoginSources, oidcSource) {
				base.LoginSources = append(base.LoginSources, oidcSource)
			}
			options = append(options, api.WithOrganizationSignIn(d.SignInSource, organizationSignInBuilder(d)))
		}
		options = append(options, api.WithAuth(*base))
		if d.Store != nil {
			// A provider's token is sealed under the tenant's key before it is
			// kept, like the passphrase hash of a local sign-in.
			options = append(options, api.WithSignInChecks(api.SignInCheckConfig{
				Seal: func(ctx context.Context, tenantID string, plaintext, aad []byte) ([]byte, error) {
					return sealTenantValue(ctx, d.TenantCrypto, d.KEK, tenantID, plaintext, aad)
				},
				Open: func(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error) {
					return openTenantValue(ctx, d.TenantCrypto, d.KEK, tenantID, sealed, aad)
				},
			}))
		}
		if localEnabled {
			// The device cookie's MAC key is derived from the session secret, so it
			// lives where that secret lives and rotates with it.
			deviceSecret, err := loadOrCreateNamedSessionSecret("auth.session_secret_file", d.AuthSessionSecretFile)
			if err != nil {
				return nil, nil, nil, err
			}
			local := api.LocalSignInConfig{
				DeviceKey:           api.DeriveLocalDeviceKey(deviceSecret),
				MaxConcurrentHashes: d.AuthLocal.MaxConcurrentHashes,
				PublicOrigin:        d.PublicOrigin,
				// The administrator's hash is sealed under the tenant's key (the
				// deployment key custody) before it reaches an event.
				Seal: func(ctx context.Context, tenantID string, plaintext, aad []byte) ([]byte, error) {
					return sealTenantValue(ctx, d.TenantCrypto, d.KEK, tenantID, plaintext, aad)
				},
				Open: func(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error) {
					return openTenantValue(ctx, d.TenantCrypto, d.KEK, tenantID, sealed, aad)
				},
			}
			if d.FirstRun != nil {
				local.LinkFile = d.FirstRun.Setup.LinkFile
				local.ClaimLoopbackOnly = d.FirstRun.Setup.ClaimLoopbackOnly
			}
			options = append(options, api.WithLocalSignIn(local))
		}
	}
	if extra.SCIM != nil {
		options = append(options, api.WithSCIM(*extra.SCIM))
		scimConfig = extra.SCIM
	}
	if extra.LDAPWriteback != nil {
		ldapWritebackConfig = extra.LDAPWriteback
	}
	return options, scimConfig, ldapWritebackConfig, nil
}

func buildOIDCAuthConfig(o config.OIDC, secure bool, httpClient *http.Client, st *store.Store, kek sealKeyWrapper, tenantCrypto ...tenantseal.Access) (*api.AuthConfig, error) {
	if !o.Enabled {
		return nil, nil
	}
	if err := o.ValidateEnabled(); err != nil {
		return nil, fmt.Errorf("server: OIDC login enabled but misconfigured (fail closed): %w", err)
	}

	if httpClient == nil {
		client, err := oidcHTTPClient(o)
		if err != nil {
			return nil, err
		}
		httpClient = client
	}
	provider, err := newOIDCProvider(o, httpClient)
	if err != nil {
		return nil, err
	}
	verifier := auth.OIDCVerifier{
		Issuer:      o.Issuer,
		ClientID:    o.ClientID,
		Keys:        provider,
		TenantClaim: o.TenantClaim,
		GroupsClaim: o.GroupsClaim,
	}
	logoutVerifier := auth.OIDCLogoutVerifier{
		// PostgreSQL owns exact-JTI replay and the login cutoff across replicas.
		// A process-local cache cannot be the authority after a restart.
		Issuer: o.Issuer, ClientID: o.ClientID, Keys: provider,
	}

	// Persistent session HMAC secret: a restart must not log users out, and HA
	// replicas must verify each other's cookies (so the secret is a shared file, not
	// process-random). Held only as []byte (AN-8) and never logged.
	secret, err := loadOrCreateNamedSessionSecret("auth.oidc.session_secret_file", o.SessionSecretFile)
	if err != nil {
		return nil, err
	}
	ttl, err := o.SessionTTLDuration()
	if err != nil { // already validated, but keep Build self-contained
		return nil, fmt.Errorf("server: auth.oidc.session_ttl: %w", err)
	}
	sessions := newBrowserSessionIssuer(secret, ttl, st)

	// Per-user → tenant mapping (TENANT-004 / RED-004): each authenticated user is
	// mapped to its real tenant; an unmapped user is rejected (fail closed). The
	// single-DefaultTenant collapse is gone.
	mapper := tenantMapperFromConfig(o)
	if st != nil {
		// M0032: a tenant claim opens a session only in a registered tenant.
		mapper.TenantKnown = func(tenantID string) (bool, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := st.GetTenant(ctx, tenantID)
			if errors.Is(err, pgx.ErrNoRows) {
				return false, nil
			}
			return err == nil, err
		}
	}

	if len(o.TenantMappings) == 0 && !o.ClaimIsTenant && (!o.AllowDefaultTenant || o.DefaultTenant == "") {
		slog.Warn("OIDC sign-in is enabled, but nobody can use it yet: no user maps to a workspace. Set auth.oidc.default_tenant with " +
			"allow_default_tenant, tenant_mappings, or claim_is_tenant beside tenant_claim")
	}
	secretSource, err := buildOIDCClientSecretSource(o, st, kek, tenantCrypto...)
	if err != nil {
		return nil, err
	}
	cfg := &api.AuthConfig{
		OIDCEnabled: o.Enabled,
		Issuer:      o.Issuer,
		OIDCEndpoints: func(ctx context.Context) (string, bool, error) {
			endpoints, err := provider.endpoints(ctx)
			return endpoints.authorization, endpoints.issParameter, err
		},
		ClientID:              o.ClientID,
		RedirectURI:           o.RedirectURI,
		DefaultTenant:         o.DefaultTenant, // legacy field; applied ONLY via the mapper's AllowDefault
		DefaultRoles:          o.DefaultRoles,
		TenantClaim:           o.TenantClaim,
		GroupsClaim:           o.GroupsClaim,
		Scopes:                o.Scopes,
		ClaimIsTenant:         o.ClaimIsTenant,
		TenantMappings:        authMappingsForAPI(o),
		AllowDefaultTenant:    o.AllowDefaultTenant,
		VerifyIDToken:         verifier.Verify,
		VerifyOIDCLogoutToken: logoutVerifier.Verify,
		ResolveTenant:         mapper.ResolveTenant,
		Sessions:              sessions,
		LoginRedirect:         o.LoginRedirect,
		Secure:                secure,
	}
	(&oidcAsker{o: o, provider: provider, client: httpClient, secret: secretSource, verifier: verifier}).attach(cfg)
	return cfg, nil
}

func buildOIDCClientSecretSource(o config.OIDC, st *store.Store, kek sealKeyWrapper, tenantCrypto ...tenantseal.Access) (oidcClientSecretSource, error) {
	ref := strings.TrimSpace(o.ClientSecretRef)
	if ref == "" {
		return nil, nil
	}
	var access tenantseal.Access
	if len(tenantCrypto) > 0 {
		access = tenantCrypto[0]
	}
	tenantID := strings.TrimSpace(o.ClientSecretTenant)
	fileRef := strings.HasPrefix(ref, "file:")
	if !fileRef && st == nil {
		return nil, errors.New("server: auth.oidc.client_secret_ref requires a credential store")
	}
	if !fileRef && kek == nil {
		return nil, errors.New("server: auth.oidc.client_secret_ref requires a credential KEK")
	}
	if fileRef || credref.IsStored(ref) {
		// The same references every other integration takes. The value is read
		// for each token exchange, so a rotated secret needs no restart.
		resolver := integrationCredentialResolver{store: st, kek: kek, crypto: access}
		return func(ctx context.Context) ([]byte, error) {
			value, err := resolver.resolve(ctx, tenantID, ref)
			if err != nil {
				return nil, fmt.Errorf("server: read auth.oidc.client_secret_ref: %w", err)
			}
			defer value.Destroy()
			plaintext := value.Bytes()
			if fileRef {
				// An editor or `echo` ends a secret file with a line break that
				// is not part of the secret.
				plaintext = bytes.TrimRight(plaintext, "\r\n")
			}
			if len(plaintext) == 0 {
				return nil, errors.New("server: auth.oidc.client_secret_ref names an empty secret")
			}
			return append([]byte(nil), plaintext...), nil
		}, nil
	}
	return func(ctx context.Context) ([]byte, error) {
		var plaintext []byte
		err := withTenantCipher(ctx, access, kek, tenantID, func(scoped context.Context, cipher tenantseal.Cipher) (err error) {
			record, err := st.GetCredential(scoped, tenantID, auth.OIDCClientSecretScope, ref, auth.OIDCClientSecretName)
			if err != nil {
				return err
			}
			plaintext, err = cipher.Open(record.Sealed, oidcClientSecretAAD(tenantID, ref))
			return err
		})
		if err != nil {
			secret.Wipe(plaintext)
			return nil, err
		}
		return plaintext, nil
	}, nil
}

func oidcClientSecretAAD(tenantID, ref string) []byte {
	// Keep this exact wire scope compatible with internal/secrets.Vault. The
	// tenant cipher owns the open after migration; a deployment-only Vault cannot.
	return []byte(tenantID + "/" + auth.OIDCClientSecretScope + "/" + ref + "/" + auth.OIDCClientSecretName)
}

func authMappingsForAPI(o config.OIDC) []api.AuthTenantMapping {
	out := make([]api.AuthTenantMapping, 0, len(o.TenantMappings))
	for _, m := range o.TenantMappings {
		out = append(out, api.AuthTenantMapping{
			Subject: m.Subject, Claim: m.Claim, Group: m.Group,
			TenantID: m.TenantID, Roles: append([]string(nil), m.Roles...),
		})
	}
	return out
}

// tenantMapperFromConfig builds the auth.TenantMapper from the config OIDC block.
func tenantMapperFromConfig(o config.OIDC) auth.TenantMapper {
	mappings := make([]auth.TenantMapping, 0, len(o.TenantMappings))
	for _, m := range o.TenantMappings {
		mappings = append(mappings, auth.TenantMapping{
			Subject: m.Subject, Claim: m.Claim, Group: m.Group,
			TenantID: m.TenantID, Roles: m.Roles,
		})
	}
	return auth.TenantMapper{
		Mappings:      mappings,
		ClaimIsTenant: o.ClaimIsTenant,
		DefaultTenant: o.DefaultTenant,
		DefaultRoles:  o.DefaultRoles,
		AllowDefault:  o.AllowDefaultTenant,
	}
}

// oidcExchange returns the authorization-code → id_token exchange against the IdP
// token endpoint (RFC 6749 §4.1.3). It posts the code and returns the id_token from
// the response. The operator configures that endpoint, or the issuer that publishes
// it, and both are https URLs, so this is not an attacker-chosen fetch.
// oidcTokens is what the token endpoint of a provider answers. The tokens are
// held as bytes and wiped by whoever receives them.
type oidcTokens struct {
	IDToken          string                 `json:"id_token"`
	Access           secretjson.StringBytes `json:"access_token"`
	Refresh          secretjson.StringBytes `json:"refresh_token"`
	ExpiresIn        json.Number            `json:"expires_in"`
	RefreshExpiresIn json.Number            `json:"refresh_expires_in"`
}

func (t *oidcTokens) wipe() {
	secret.Wipe(t.Access)
	secret.Wipe(t.Refresh)
}

// oidcRefusal is an error answer of a token endpoint (RFC 6749 section 5.2).
type oidcRefusal struct {
	status            int
	code, description string
}

func (e *oidcRefusal) Error() string {
	return fmt.Sprintf("server: oidc token endpoint returned %d (%.100q: %.300q)", e.status, e.code, e.description)
}

// requestOIDCTokens posts one grant to the token endpoint with the client's
// authentication. extra carries a secret value that must not become a string.
func requestOIDCTokens(ctx context.Context, o config.OIDC, address string, client *http.Client, secretSource oidcClientSecretSource,
	form url.Values, extraName string, extra []byte) ([]byte, error) {
	form.Set("client_id", o.ClientID)
	clientSecret, err := oidcClientSecretBytes(ctx, o, secretSource)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(clientSecret)
	body := oidcTokenRequestBody(form, clientSecret)
	defer func() { secret.Wipe(body) }()
	if extraName != "" {
		body = append(body, "&"+extraName+"="...)
		body = appendFormEscapedBytes(body, extra)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req) // #nosec G704 -- the operator's configured https token endpoint (CWE-918)
	if err != nil {
		return nil, fmt.Errorf("server: oidc token exchange: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// The code says whether the client secret, the redirect address or the
		// grant was refused.
		var refusal struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&refusal)
		return nil, &oidcRefusal{status: resp.StatusCode, code: refusal.Error, description: refusal.Description}
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("server: read oidc token response: %w", err)
	}
	return answer, nil
}

// exchangeOIDCCode redeems an authorization code.
func exchangeOIDCCode(ctx context.Context, o config.OIDC, provider *oidcProvider, client *http.Client,
	secretSource oidcClientSecretSource, code, pkceVerifier string) (oidcTokens, error) {
	var out oidcTokens
	if pkceVerifier == "" {
		return out, errors.New("server: oidc PKCE verifier is required")
	}
	endpoints, err := provider.endpoints(ctx)
	if err != nil {
		return out, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", pkceVerifier)
	form.Set("redirect_uri", o.RedirectURI)
	answer, err := requestOIDCTokens(ctx, o, endpoints.token, client, secretSource, form, "", nil)
	if err != nil {
		return out, err
	}
	defer secret.Wipe(answer)
	if err := json.Unmarshal(answer, &out); err != nil {
		return out, fmt.Errorf("server: decode oidc token response: %w", err)
	}
	if out.IDToken == "" {
		out.wipe()
		return out, errors.New("server: oidc token response carried no id_token")
	}
	return out, nil
}

func oidcClientSecretBytes(ctx context.Context, o config.OIDC, source oidcClientSecretSource) ([]byte, error) {
	if source != nil {
		b, err := source(ctx)
		if err != nil {
			return nil, fmt.Errorf("server: load oidc client secret: %w", err)
		}
		return b, nil
	}
	if len(o.ClientSecret) == 0 {
		return nil, nil
	}
	// Return an OWNED copy. The caller wipes whatever it gets back (see the
	// `defer secret.Wipe(clientSecret)` in oidcExchange), and the config field has
	// to survive for the next exchange — so the derived buffer is what gets wiped,
	// never the operator-supplied one. The previous []byte(string) conversion
	// copied by accident; this copies on purpose.
	return append([]byte(nil), o.ClientSecret...), nil
}

func oidcTokenRequestBody(form url.Values, clientSecret []byte) []byte {
	body := []byte(form.Encode())
	if len(clientSecret) == 0 {
		return body
	}
	if len(body) > 0 {
		body = append(body, '&')
	}
	body = append(body, "client_secret="...)
	return appendFormEscapedBytes(body, clientSecret)
}

func appendFormEscapedBytes(dst, value []byte) []byte {
	const hex = "0123456789ABCDEF"
	for _, b := range value {
		switch {
		case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9', b == '-', b == '_', b == '.', b == '~':
			dst = append(dst, b)
		case b == ' ':
			dst = append(dst, '+')
		default:
			dst = append(dst, '%', hex[b>>4], hex[b&0x0f])
		}
	}
	return dst
}

// loadOrCreateSessionSecret returns the HMAC secret that signs session cookies,
// persisted at path so a restart does not invalidate live sessions and HA replicas
// share one secret. It is created (0600, in a 0700 dir) with 32 bytes of CSPRNG
// output on first boot if absent. The secret is returned as []byte and is never
// logged (AN-8). Randomness routes through the crypto boundary (AN-3).
func loadOrCreateSessionSecret(path string) ([]byte, error) {
	return loadOrCreateNamedSessionSecret("auth.oidc.session_secret_file", path)
}

func loadOrCreateNamedSessionSecret(field, path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("server: %s is required to persist the session secret", field)
	}
	secret, err := secretfile.LoadOrCreate(path, func() ([]byte, error) {
		return crypto.RandomBytes(32)
	})
	if err != nil {
		return nil, fmt.Errorf("server: load session secret %q: %w", path, err)
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("server: session secret %q is too short (%d bytes); want >= 32", path, len(secret))
	}
	return secret, nil
}

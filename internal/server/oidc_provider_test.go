// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// publishingProvider is an identity provider behind a private CA that publishes its
// endpoints and one signing key at a time.
type publishingProvider struct {
	*httptest.Server
	mu           sync.Mutex
	key          *jose.SigningKey
	ecdsa        *crypto.LockedSigner // signs instead of key when set
	down         bool
	issParameter bool
	issuer       string // what the discovery document says, when not its address
	keyReads     int
	answer       url.Values // what /authorize adds to the callback instead of a code
	claims       map[string]any
}

func newPublishingProvider(t *testing.T) *publishingProvider {
	t.Helper()
	p := &publishingProvider{}
	p.rotate(t, "key-1")
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		issuer := p.issuer
		if issuer == "" {
			issuer = p.URL
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/jwks", "authorization_response_iss_parameter_supported": p.issParameter,
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.keyReads++
		document, err := p.key.PublicJWKS()
		if p.ecdsa != nil {
			var key crypto.JWK
			if key, err = crypto.PublicJWK(p.ecdsa.Public(), "ec-1"); err == nil {
				document, err = json.Marshal(crypto.JWKS{Keys: []crypto.JWK{key}})
			}
		}
		if err != nil || p.down {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(document)
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		q := r.URL.Query()
		p.claims["nonce"] = q.Get("nonce")
		answer := url.Values{"state": {q.Get("state")}, "code": {"one-time-code"}}
		if p.answer != nil {
			answer.Del("code")
			for name, values := range p.answer {
				answer[name] = values
			}
		}
		if p.issParameter {
			answer.Set("iss", p.URL)
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+answer.Encode(), http.StatusFound) // #nosec G710 -- test redirect within its own local server (CWE-601)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || r.PostForm.Get("client_secret") == "wrong" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client", "error_description": "bad client secret"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": p.sign(t, p.claims), "token_type": "Bearer"})
	})
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Close)
	now := time.Now()
	p.claims = map[string]any{"iss": p.URL, "aud": "trstctl-ui", "sub": "alice", "tenant": servedTestTenant,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	return p
}

func (p *publishingProvider) rotate(t *testing.T, id string) {
	t.Helper()
	key, err := jose.GenerateRSASigningKey(id)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key = key
}

func (p *publishingProvider) change(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

func (p *publishingProvider) sign(t *testing.T, claims map[string]any) string {
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Error(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ecdsa != nil {
		token, err := crypto.SignJWT(p.ecdsa, "ec-1", claims)
		if err != nil {
			t.Error(err)
		}
		return token
	}
	token, err := p.key.Sign(payload)
	if err != nil {
		t.Error(err)
	}
	return token
}

func (p *publishingProvider) keysRead() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keyReads
}

func (p *publishingProvider) caFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "idp-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Providers replace their signing keys on their own schedule. Pinned keys then
// refuse every sign-in until somebody replaces the file.
func TestOIDCKeysFollowTheProvider(t *testing.T) {
	published := newPublishingProvider(t)
	provider, err := newOIDCProvider(config.OIDC{Issuer: published.URL}, published.Client())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	provider.keys.now = func() time.Time { return now }
	provider.discovery.now = provider.keys.now
	claims := map[string]any{"sub": "alice"}
	accepts := func(token, what string, want bool) {
		t.Helper()
		payload, err := provider.Verify(token)
		if got := err == nil && strings.Contains(string(payload), "alice"); got != want {
			t.Fatalf("%s: accepted=%t err=%v, want %t", what, got, err, want)
		}
	}

	published.change(func() { published.down = true })
	first := published.sign(t, claims)
	accepts(first, "a provider that is down", false)
	published.change(func() { published.down = false })
	now = now.Add(2 * time.Second)
	accepts(first, "the provider is back", true)
	reads := published.keysRead()
	for range 50 {
		accepts(first, "a known key", true)
	}
	if got := published.keysRead(); got != reads {
		t.Fatalf("a known key was read again %d times", got-reads)
	}

	published.rotate(t, "key-2")
	second := published.sign(t, claims)
	now = now.Add(time.Minute)
	accepts(second, "the provider's new key", true)
	accepts(first, "the key it withdrew", false)

	// Tokens nobody can verify do not turn into a stream of requests.
	reads = published.keysRead()
	now = now.Add(time.Minute)
	for range 200 {
		accepts(first, "a stream of bad tokens", false)
	}
	if got := published.keysRead() - reads; got != 1 {
		t.Fatalf("200 bad tokens caused %d reads, want 1", got)
	}

	// The last keys bridge an outage, but not without end.
	published.change(func() { published.down = true })
	now = now.Add(3 * time.Hour)
	accepts(second, "a provider outage of hours", true)
	now = now.Add(providerUsable)
	accepts(second, "a provider outage of more than a day", false)
}

// An operator names the provider's issuer and nothing else about it. A sign-in that
// does not finish returns the browser to the sign-in page and leaves the reason in
// the server log.
func TestServedOIDCReadsTheProviderItself(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(*publishingProvider, *config.OIDC)
		want    string // where the browser lands
		log     string // the reason in the server log
	}{
		"issuer and private CA":                        {func(*publishingProvider, *config.OIDC) {}, "/", ""},
		"a provider that names itself in the callback": {func(p *publishingProvider, _ *config.OIDC) { p.issParameter = true }, "/", ""},
		"a provider that signs with an elliptic curve": {func(p *publishingProvider, _ *config.OIDC) {
			key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(key.Destroy)
			p.ecdsa = key
		}, "/", ""},
		"a private CA nobody configured": {func(_ *publishingProvider, o *config.OIDC) { o.CAFile = "" }, "/login?error=sign_in_refused", "certificate"},
		"another issuer than the provider's own": {func(p *publishingProvider, _ *config.OIDC) { p.issuer = "https://login.example.test/realm" },
			"/login?error=sign_in_refused", "the provider calls itself \\\"https://login.example.test/realm\\\""},
		"a wrong client secret": {func(_ *publishingProvider, o *config.OIDC) { o.ClientSecret = []byte("wrong") }, "/login?error=sign_in_refused", "invalid_client"},
		"a person who may not use the application": {func(p *publishingProvider, _ *config.OIDC) {
			p.answer = url.Values{"error": {"access_denied"}, "error_description": {"alice is not assigned"}}
		}, "/login?error=sign_in_refused", "access_denied: alice is not assigned"},
		"a callback parameter the provider never announced": {func(_ *publishingProvider, o *config.OIDC) { o.AuthorizationResponseIssParamSupported = true },
			"/login?error=sign_in_refused", "the provider's answer has no iss parameter"},
	} {
		t.Run(name, func(t *testing.T) {
			provider := newPublishingProvider(t)
			settings := config.OIDC{
				Enabled: true, Issuer: provider.URL, ClientID: "trstctl-ui", CAFile: provider.caFile(t),
				RedirectURI:       "http://127.0.0.1:1/auth/callback",
				SessionSecretFile: filepath.Join(t.TempDir(), "session.secret"), SessionTTL: "1h",
				TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"viewer"},
			}
			tc.prepare(provider, &settings)
			h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.OIDC = settings })
			logged := &syncBuffer{} // the provider writes its refused handshake here too
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(logged, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			browser := provider.Client()
			browser.Jar = jar
			browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			next := func(target string) string {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Accept", "text/html")
				resp, err := browser.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				drainBody(resp)
				return resp.Header.Get("Location")
			}
			landed := next(h.ts.URL + "/auth/login")
			if strings.HasPrefix(landed, provider.URL+"/authorize?") {
				callback, err := url.Parse(next(landed))
				if err != nil {
					t.Fatal(err)
				}
				landed = next(h.ts.URL + "/auth/callback?" + callback.RawQuery)
			}
			if landed != tc.want {
				t.Fatalf("the browser landed on %q, want %q; log:\n%s", landed, tc.want, logged.String())
			}
			if !strings.Contains(logged.String(), tc.log) {
				t.Fatalf("the log does not say %q:\n%s", tc.log, logged.String())
			}
		})
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// Another job of the same CI issuer has a real token with the right audience.
// With bounds it can neither log in nor exchange it, the caller learns only that
// it was refused, and the audit record names what did not match.
func TestServedMachineLoginBoundsRefuseAnotherJobOfTheSameIssuer(t *testing.T) {
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	jwk, err := crypto.PublicJWK(signer.Public(), "bounds-key")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(crypto.JWKS{Keys: []crypto.JWK{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://token.actions.githubusercontent.com"
	cfgs := []config.MachineAuthMethod{{Name: "oidc", TenantID: servedTestTenant, Issuer: issuer, Audience: "trstctl",
		JWKSJSON: string(jwks), Scopes: []string{"secrets:read"}, BoundSubjects: []string{"repo:acme/deploy:*"},
		BoundClaims: map[string][]string{"ref": {"refs/heads/main", "refs/tags/v*"}}}}
	validated := config.Default()
	validated.Secrets.MachineAuth = cfgs
	if err := validated.Validate(); err != nil {
		t.Fatalf("bounded method: %v", err)
	}
	methods, err := machineAuthMethodsFromConfig(cfgs)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{SPIFFE: config.SPIFFEProtocol{
		Enabled: true, TenantID: servedTestTenant, TrustDomain: "served.test", SocketPath: filepath.Join(t.TempDir(), "cp.sock"),
	}}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.MachineAuthMethods = withMachineCredentialReplayGuard(methods, d.Store)
	})
	mint := func(subject, ref string) string {
		t.Helper()
		now := time.Now()
		token, err := crypto.SignJWT(signer, "bounds-key", map[string]any{"iss": issuer, "sub": subject, "ref": ref,
			"aud": "trstctl", "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "jti": uuid.NewString()})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	send := func(path, contentType, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, h.ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-Tenant-ID", h.tenant)
		req.Header.Set("Idempotency-Key", uuid.NewString())
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(data)
	}
	login := func(token string) (int, string) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"method": "oidc", "credential": token})
		if err != nil {
			t.Fatal(err)
		}
		return send("/api/v1/secrets/login", "application/json", string(body))
	}
	exchange := func(token string) (int, string) {
		t.Helper()
		return send("/oauth2/token", "application/x-www-form-urlencoded", url.Values{"grant_type": {tokenExchangeGrant},
			"subject_token": {token}, "subject_token_type": {tokenTypeJWT}, "audience": {"https://internal"}}.Encode())
	}
	for _, refused := range []struct{ subject, ref, claim string }{
		{"repo:acme/lint:ref:refs/heads/main", "refs/heads/main", "sub"},
		{"repo:acme/deploy:ref:refs/heads/topic", "refs/heads/topic", "ref"},
	} {
		token := mint(refused.subject, refused.ref)
		status, body := login(token)
		if status != http.StatusUnauthorized || strings.Contains(body, refused.claim+" ") || strings.Contains(body, "bound") || strings.Contains(body, refused.subject) {
			t.Fatalf("login of %s: HTTP %d %s", refused.subject, status, body)
		}
		status, body = exchange(token)
		if status != http.StatusBadRequest || !strings.Contains(body, "the subject token was not accepted") || strings.Contains(body, "access_token") {
			t.Fatalf("exchange of %s: HTTP %d %s", refused.subject, status, body)
		}
		records := countEvents(t, h, "auth.rejected", `"method":"oidc","issuer":"`+issuer+`","subject":"`+refused.subject+`","claim":"`+refused.claim+`"`)
		if records != 2 {
			t.Fatalf("refusals of %s recorded %d times, want the login and the exchange", refused.subject, records)
		}
		if countEvents(t, h, "auth.rejected", token) != 0 {
			t.Fatal("the audit record holds the token")
		}
	}
	own := mint("repo:acme/deploy:ref:refs/heads/main", "refs/heads/main")
	if status, body := login(own); status != http.StatusOK && status != http.StatusCreated {
		t.Fatalf("the named job's login: HTTP %d %s", status, body)
	}
	if status, body := exchange(mint("repo:acme/deploy:ref:refs/tags/v1", "refs/tags/v1")); status != http.StatusOK {
		t.Fatalf("the named job's exchange: HTTP %d %s", status, body)
	}
}

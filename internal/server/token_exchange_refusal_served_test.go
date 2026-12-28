// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// A job asks only for the audiences its login method gives it, and every
// refusal says what kind it is, leaves one record that the caller's reference
// finds, and does not use the token up.
func TestServedTokenExchangeRefusalsSayWhatToLookAt(t *testing.T) {
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	jwk, err := crypto.PublicJWK(signer.Public(), "audience-key")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(crypto.JWKS{Keys: []crypto.JWK{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://ci.example.test"
	methods, err := machineAuthMethodsFromConfig([]config.MachineAuthMethod{{
		Name: "oidc", TenantID: servedTestTenant, Issuer: issuer, Audience: "trstctl",
		JWKSJSON: string(jwks), Scopes: []string{"certs:read"},
		ExchangeAudiences: []config.ExchangeAudienceRule{{Subject: "build-*", Audiences: []string{"https://artifacts.internal"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{SPIFFE: config.SPIFFEProtocol{
		Enabled: true, TenantID: servedTestTenant, TrustDomain: "served.test",
		SocketPath: filepath.Join(t.TempDir(), "cp.sock"),
	}}, func(d *Deps) {
		d.MachineAuthMethods = withMachineCredentialReplayGuard(methods, d.Store)
	})
	mint := func(sub string, life time.Duration) string {
		now := time.Now().UTC()
		token, err := crypto.SignJWT(signer, "audience-key", map[string]any{
			"iss": issuer, "aud": "trstctl", "sub": sub,
			"iat": now.Add(-time.Hour).Unix(), "exp": now.Add(life).Unix(), "jti": uuid.NewString(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	exchange := func(subject, audience string) (int, string, string) {
		t.Helper()
		form := url.Values{
			"grant_type": {tokenExchangeGrant}, "subject_token": {subject},
			"subject_token_type": {tokenTypeJWT}, "audience": {audience},
		}
		req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/oauth2/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Tenant-ID", h.tenant)
		response, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		var body struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, body.Error, body.Description
	}
	admin := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "audit-reader", []string{string(authz.Wildcard)})
	records := func(description string) {
		t.Helper()
		_, rest, found := strings.Cut(description, "(look up ")
		reference, _, _ := strings.Cut(rest, " ")
		if !found || !strings.HasPrefix(reference, "ref-") {
			t.Fatalf("no reference in %q", description)
		}
		code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/audit/events?q="+reference, admin, "", nil)
		if code != http.StatusOK || strings.Count(string(body), `"auth.rejected"`) != 1 {
			t.Fatalf("the reference %s finds: HTTP %d %s", reference, code, body)
		}
	}

	token := mint("build-42", 10*time.Minute)
	status, code, why := exchange(token, "https://billing.internal")
	if status != http.StatusBadRequest || code != "invalid_target" || !strings.Contains(why, "billing.internal") {
		t.Fatalf("an audience it was not given: HTTP %d %s %q", status, code, why)
	}
	records(why)
	// The refusal did not use the token up.
	if status, code, why := exchange(token, "https://artifacts.internal"); status != http.StatusOK {
		t.Fatalf("its own audience: HTTP %d %s %q", status, code, why)
	}
	status, _, why = exchange(token, "https://artifacts.internal")
	if status != http.StatusBadRequest || !strings.Contains(why, "already used") {
		t.Fatalf("a repeated exchange: HTTP %d %q", status, why)
	}
	records(why)
	if status, code, why := exchange(mint("deploy-1", 10*time.Minute), "https://artifacts.internal"); status != http.StatusBadRequest || code != "invalid_target" {
		t.Fatalf("a job with no rule: HTTP %d %s %q", status, code, why)
	}
	status, _, why = exchange(mint("build-7", -time.Minute), "https://artifacts.internal")
	if status != http.StatusBadRequest || !strings.Contains(why, "expired") {
		t.Fatalf("an expired token: HTTP %d %q", status, why)
	}
	records(why)
}

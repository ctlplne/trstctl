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

func tokenExchangeAdmissionFixture(t *testing.T) (*servedHarness, func() string, func(string) (int, map[string]any)) {
	t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	jwk, err := crypto.PublicJWK(signer.Public(), "method-admission-key")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(crypto.JWKS{Keys: []crypto.JWK{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://method-admission.example.test"
	methods, err := machineAuthMethodsFromConfig([]config.MachineAuthMethod{{
		Name: "oidc", TenantID: servedTestTenant, Issuer: issuer, Audience: "trstctl",
		JWKSJSON: string(jwks), Scopes: []string{"certs:read"}, PrincipalPrefix: "svc-",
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
	mint := func() string {
		t.Helper()
		now := time.Now().UTC()
		token, err := crypto.SignJWT(signer, "method-admission-key", map[string]any{
			"iss": issuer, "aud": "trstctl", "sub": "service-member",
			"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "jti": uuid.NewString(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	exchange := func(subject string) (int, map[string]any) {
		t.Helper()
		form := url.Values{
			"grant_type": {tokenExchangeGrant}, "subject_token": {subject},
			"subject_token_type": {tokenTypeJWT}, "audience": {"https://service.internal"},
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
		var body map[string]any
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, body
	}
	return h, mint, exchange
}

func TestServedTokenExchangeHonorsMachineMethodAdmission(t *testing.T) {
	h, mint, exchange := tokenExchangeAdmissionFixture(t)
	if status, body := exchange(mint()); status != http.StatusOK || body["access_token"] == "" {
		t.Fatalf("baseline exchange: HTTP %d %v", status, redactedExchange(body))
	}
	if err := h.srv.orch.SetMachineAuthMethodOverride(t.Context(), h.tenant, "oidc", "operator", true); err != nil {
		t.Fatal(err)
	}
	disabledToken := mint()
	if status, body := exchange(disabledToken); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("disabled method exchange: HTTP %d %v", status, redactedExchange(body))
	}
	if err := h.srv.orch.SetMachineAuthMethodOverride(t.Context(), h.tenant, "oidc", "operator", false); err != nil {
		t.Fatal(err)
	}
	if status, body := exchange(disabledToken); status != http.StatusOK || body["access_token"] == "" {
		t.Fatalf("enabled method exchange: HTTP %d %v", status, redactedExchange(body))
	}
}

func TestServedTokenExchangeHonorsMemberOffboarding(t *testing.T) {
	h, mint, exchange := tokenExchangeAdmissionFixture(t)
	if status, body := exchange(mint()); status != http.StatusOK || body["access_token"] == "" {
		t.Fatalf("baseline exchange: HTTP %d %v", status, redactedExchange(body))
	}
	admin := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "admission-admin", []string{string(authz.Wildcard)})
	// M0034: the fixture's oidc machine principal carries its "svc-" prefix.
	const principal = "svc-service-member"
	upsertMember(t, h.ts, admin, principal, []string{"viewer"})
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/members/"+url.PathEscape(principal)+"/offboard",
		admin, "offboard-exchange-member", map[string]string{"reason": "access removed"})
	if code != http.StatusOK {
		t.Fatalf("member offboard: HTTP %d %s", code, body)
	}
	if status, result := exchange(mint()); status != http.StatusBadRequest || result["error"] != "invalid_grant" {
		t.Fatalf("offboarded member exchange: HTTP %d %v", status, redactedExchange(result))
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authmethod"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// A job that proves who it is holds no stored key and no right that works
// without the proof. The direct route follows the deployment's rules of who may
// ask for which login name and for how long.
func TestServedSSHAttestedJobGetsNothingWithoutItsProof(t *testing.T) {
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	jwk, err := crypto.PublicJWK(signer.Public(), "job-key")
	if err != nil {
		t.Fatal(err)
	}
	jwks := crypto.JWKS{Keys: []crypto.JWK{jwk}}
	raw, err := json.Marshal(jwks)
	if err != nil {
		t.Fatal(err)
	}
	var publicJWKS map[string]any
	if err := json.Unmarshal(raw, &publicJWKS); err != nil {
		t.Fatal(err)
	}
	proof, err := crypto.SignJWT(signer, "job-key", map[string]any{
		"iss": "https://kubernetes.default.svc", "aud": []string{"trstctl"},
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"sub": "system:serviceaccount:ci:deploy",
		"kubernetes.io": map[string]any{
			"namespace": "ci", "serviceaccount": map[string]any{"name": "deploy", "uid": "uid-1"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	protocols := config.Protocols{SSH: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}}
	protocols.SSHUserPrincipals = []string{"deploy", "oncall"}
	protocols.SSHAttestedPrincipalClaims = []string{"k8s_sat:sa"}
	protocols.SSHUserCertificateRules = []config.SSHUserCertificateRule{{Subjects: []string{"provisioner"}, Principals: []string{"oncall"}, MaxTTL: "1h"}}
	h := newOperatingServedHarness(t, protocols, withSecretsEnabled(t, nil), func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{Enabled: true, TrustDomain: "served.test", DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour}
		d.MachineAuthMethods = withMachineCredentialReplayGuard(func(tenantID string) []authmethod.Method {
			return []authmethod.Method{authmethod.KubernetesSATMethod{
				JWKS: jwks, Issuer: "https://kubernetes.default.svc", Audience: "trstctl", TenantID: tenantID,
				AllowedServiceAccounts: map[string]bool{"ci/deploy": true}, Scopes: []string{"certs:attest"},
			}}
		}, d.Store)
	})
	admin := seedScopedToken(t, h.store, h.tenant, "issuers:write")
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attester-trust-sources", admin, "job-trust", map[string]any{
		"name": "cluster", "method": "k8s_sat", "issuer": "https://kubernetes.default.svc", "audience": "trstctl", "jwks": publicJWKS,
	}); status != http.StatusCreated {
		t.Fatalf("trust source = %d %s", status, body)
	}

	login, err := json.Marshal(map[string]any{"method": "kubernetes", "credential": proof})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/api/v1/secrets/login", bytes.NewReader(login))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", h.tenant)
	req.Header.Set("Idempotency-Key", "job-login")
	resp, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	status := resp.StatusCode
	var session struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &session); err != nil || status >= 300 || session.Token == "" {
		t.Fatalf("machine login = %d %s", status, body)
	}
	pub := sshTestPublicKey(t)
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/ssh/attested-user-certs", session.Token, "job-cert", map[string]any{
		"method": "k8s_sat", "payload_base64": base64.StdEncoding.EncodeToString([]byte(proof)),
		"public_key": pub, "principals": []string{"deploy"}, "ttl_seconds": 600,
	})
	if status != http.StatusCreated {
		t.Fatalf("attested certificate with the session alone = %d %s", status, body)
	}

	direct := func(principal string, ttl int) map[string]any {
		return map[string]any{"certificate_type": "user", "public_key": pub, "key_id": "x", "principals": []string{principal}, "ttl_seconds": ttl}
	}
	for _, path := range []string{"/api/v1/ssh/certificates", "/api/v1/ssh/certificates/preview", "/ssh/issue/user"} {
		if status, body := sshPost(t, h.ts, path, session.Token, "job-direct"+path, direct("deploy", 600)); status != http.StatusForbidden {
			t.Errorf("%s with only certs:attest = %d %s, want 403", path, status, body)
		}
	}

	issuer := seedScopedTokenSubject(t, h.store, h.tenant, "platform-person", "certs:issue")
	provisioner := seedScopedTokenSubject(t, h.store, h.tenant, "provisioner", "certs:issue")
	for i, c := range []struct {
		name, token, principal string
		ttl, want              int
	}{
		{"no rule names the caller", issuer, "oncall", 600, http.StatusForbidden},
		{"no rule gives the login", provisioner, "deploy", 600, http.StatusForbidden},
		{"longer than the rule", provisioner, "oncall", 7200, http.StatusForbidden},
		{"within the rule", provisioner, "oncall", 600, http.StatusCreated},
	} {
		if status, body := sshPost(t, h.ts, "/api/v1/ssh/certificates", c.token, "rule-"+string(rune('a'+i)), direct(c.principal, c.ttl)); status != c.want {
			t.Errorf("%s = %d %s, want %d", c.name, status, body, c.want)
		}
	}
	raw2 := map[string]any{"public_key": pub, "key_id": "x", "principals": []string{"deploy"}, "ttl_seconds": 600}
	if status, body := sshPost(t, h.ts, "/ssh/issue/user", issuer, "raw-rule", raw2); status != http.StatusForbidden {
		t.Errorf("raw route outside the rules = %d %s, want 403", status, body)
	}
}

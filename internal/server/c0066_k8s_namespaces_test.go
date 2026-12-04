// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// TestC0066K8sTrustSourceEnforcesAllowedNamespaces proves a tenant k8s_sat
// source built from stored values refuses a token from a namespace it does not
// name, and still accepts the named one.
func TestC0066K8sTrustSourceEnforcesAllowedNamespaces(t *testing.T) {
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	jwk, err := crypto.PublicJWK(signer.Public(), "k1")
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(crypto.JWKS{Keys: []crypto.JWK{jwk}})
	token := func(ns string) string {
		tok, err := crypto.SignJWT(signer, "k1", map[string]any{
			"iss": "https://k.example", "aud": []string{"trstctl"}, "exp": time.Now().Add(time.Hour).Unix(),
			"sub": "system:serviceaccount:" + ns + ":web",
			"kubernetes.io": map[string]any{"namespace": ns,
				"serviceaccount": map[string]any{"name": "web", "uid": "u1"}, "pod": map[string]any{"name": "p", "uid": "u2"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	source := store.WorkloadAttesterTrustSource{ID: "s1", Method: "k8s_sat", Issuer: "https://k.example",
		Audience: "trstctl", JWKS: jwks, AllowedNamespaces: []string{"prod"}}
	a, err := attestorFromTrustSource(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Attest(context.Background(), []byte(token("prod"))); err != nil {
		t.Fatalf("named namespace refused: %v", err)
	}
	if _, err := a.Attest(context.Background(), []byte(token("kube-system"))); err == nil {
		t.Fatal("token from a namespace outside allowed_namespaces attested")
	}
}

// TestC0066ServedK8sSourcePersistsAllowedNamespaces proves the namespace list
// survives create, projection and read, and that a bad name is refused.
func TestC0066ServedK8sSourcePersistsAllowedNamespaces(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{
			Enabled: true, TrustDomain: "served.test", DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour,
		}
	})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "c0066-ns-admin@example.test",
		"certs:issue", "certs:read", "issuers:read", "issuers:write")
	const path = "/api/v1/workloads/attester-trust-sources"
	base := func(name string, ns []string) map[string]any {
		return map[string]any{"name": name, "method": "k8s_sat", "issuer": "https://k.example", "audience": "trstctl",
			"jwks": servedDynamicK8sTrustFixture(t, name).JWKS, "allowed_namespaces": ns}
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, path, admin, "c0066-bad", base("c0066-bad", []string{"Not_A_Namespace"})); status != http.StatusBadRequest {
		t.Fatalf("bad namespace: %d %s", status, body)
	}
	status, body := secretsReqKey(t, h, http.MethodPost, path, admin, "c0066-ok", base("c0066-ok", []string{"prod"}))
	if status != http.StatusCreated {
		t.Fatalf("create: %d %s", status, body)
	}
	var got struct {
		ID                string   `json:"id"`
		AllowedNamespaces []string `json:"allowed_namespaces"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	status, body = secretsReqKey(t, h, http.MethodGet, path+"/"+got.ID, admin, "", nil)
	if status != http.StatusOK || json.Unmarshal(body, &got) != nil || len(got.AllowedNamespaces) != 1 || got.AllowedNamespaces[0] != "prod" {
		t.Fatalf("read back = %d %s", status, body)
	}
}

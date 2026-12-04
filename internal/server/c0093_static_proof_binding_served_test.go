// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// C0093: an AWS instance identity document never expires, so on the broker
// route it mints only for the public key its workload first used. A copy
// presented with another key mints nothing, the real workload keeps minting
// with its key, and rotating the trust source lets the workload bind afresh.
func TestC0093BrokerBindsAStaticProofToItsFirstKey(t *testing.T) {
	doc := []byte(`{"instanceId":"i-0c0093","accountId":"111122223333","region":"us-east-1","instanceType":"m5.large","imageId":"ami-1","pendingTime":"2026-01-01T00:00:00Z"}`)
	iid, root, err := crypto.SignCMS(doc)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AgentBroker = AgentBrokerConfig{
			Enabled: true, TrustDomain: "served.test", DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour,
			PolicyModule: servedBrokerAllowPolicy,
		}
	})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "c0093-trust-admin@example.test",
		"certs:issue", "certs:read", "issuers:read", "issuers:write")
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attester-trust-sources", admin, "c0093-trust",
		map[string]any{"name": "c0093-aws", "method": "aws_iid", "root_certs_pem": []string{rootPEM}, "allowed_accounts": []string{"111122223333"}})
	if status != http.StatusCreated {
		t.Fatalf("create trust source: %d %s", status, raw)
	}
	token := seedScopedToken(t, h.store, h.tenant, "certs:issue", "certs:read")
	body := func(publicKeyPEM string) map[string]any {
		return map[string]any{"agent_id": "agent-7", "method": "aws_iid",
			"payload_base64": base64.StdEncoding.EncodeToString(iid), "public_key_pem": publicKeyPEM,
			"scopes": []string{"mcp:graph.read"}}
	}
	workloadKey, copiedProofKey := servedAttestedPublicKeyPEM(t), servedAttestedPublicKeyPEM(t)
	first := servedBrokerIssue(t, h, token, "c0093-first", body(workloadKey), http.StatusCreated)
	if first.CredentialID == "" {
		t.Fatalf("first broker issue = %+v", first)
	}
	if stolen := servedBrokerIssue(t, h, token, "c0093-copied", body(copiedProofKey), http.StatusForbidden); stolen.CredentialID != "" {
		t.Fatalf("a copied instance document minted for another key: %+v", stolen)
	}
	again := servedBrokerIssue(t, h, token, "c0093-again", body(workloadKey), http.StatusCreated)
	if again.CredentialID == "" || again.CertificatePEM == first.CertificatePEM {
		t.Fatalf("the workload's own key could not mint again: %+v", again)
	}
}

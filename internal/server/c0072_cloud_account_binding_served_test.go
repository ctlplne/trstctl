// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// A cloud provider signs every customer's machines with the same keys. A
// tenant trust source therefore has to name the accounts it serves: a proof
// from someone else's account must not pass, and a source saved before the
// binding existed must verify nothing until an administrator supplies it.
func TestC0072CloudTrustSourceIsBoundToNamedAccounts(t *testing.T) {
	sign := func(doc string) ([]byte, []byte) {
		t.Helper()
		proof, root, err := crypto.SignCMS([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return proof, root
	}
	oursAWS, awsRoot := sign(`{"instanceId":"i-0c0072ours","accountId":"111122223333","region":"us-east-1","instanceType":"m5.large","imageId":"ami-1"}`)
	// The test signer makes a new root per document, so each source trusts both
	// roots: in production the provider's one root already covers every customer.
	foreignAWS, foreignAWSRoot := sign(`{"instanceId":"i-0c0072theirs","accountId":"999900001111","region":"us-east-1","instanceType":"m5.large","imageId":"ami-1"}`)
	const oursSub, theirsSub = "0a1b2c3d-0000-4000-8000-00000000c072", "ffffffff-0000-4000-8000-00000000c072"
	oursAzure, azureRoot := sign(`{"vmId":"c0072-ours","subscriptionId":"` + oursSub + `","resourceGroupName":"rg","location":"eastus","name":"web"}`)
	foreignAzure, foreignAzureRoot := sign(`{"vmId":"c0072-theirs","subscriptionId":"` + theirsSub + `","resourceGroupName":"rg","location":"eastus","name":"web"}`)

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{
			Enabled: true, TrustDomain: "served.test", DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour,
		}
	})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "c0072-trust-admin@example.test",
		"certs:issue", "certs:read", "issuers:read", "issuers:write")
	const path = "/api/v1/workloads/attester-trust-sources"

	for name, body := range map[string]map[string]any{
		"aws-unbound":     {"name": "c0072-a", "method": "aws_iid", "root_certs_pem": []string{string(certPEM(awsRoot))}},
		"aws-empty":       {"name": "c0072-b", "method": "aws_iid", "root_certs_pem": []string{string(certPEM(awsRoot))}, "allowed_accounts": []string{}},
		"aws-malformed":   {"name": "c0072-c", "method": "aws_iid", "root_certs_pem": []string{string(certPEM(awsRoot))}, "allowed_accounts": []string{"*"}},
		"azure-unbound":   {"name": "c0072-d", "method": "azure_imds", "root_certs_pem": []string{string(certPEM(azureRoot))}},
		"azure-malformed": {"name": "c0072-e", "method": "azure_imds", "root_certs_pem": []string{string(certPEM(azureRoot))}, "allowed_accounts": []string{"sub"}},
		"gcp-unbound": {"name": "c0072-f", "method": "gcp_iit", "issuer": "https://accounts.google.com", "audience": "trstctl",
			"jwks": servedDynamicK8sTrustFixture(t, "c0072-gcp").JWKS},
		"gcp-no-audience": {"name": "c0072-g", "method": "gcp_iit", "issuer": "https://accounts.google.com",
			"jwks": servedDynamicK8sTrustFixture(t, "c0072-gcp2").JWKS, "allowed_accounts": []string{"my-project-1"}},
		"tpm-with-accounts": {"name": "c0072-h", "method": "tpm", "root_certs_pem": []string{string(certPEM(awsRoot))}, "allowed_accounts": []string{"111122223333"}},
	} {
		status, resp := secretsReqKey(t, h, http.MethodPost, path, admin, "c0072-refuse-"+name, body)
		if status != http.StatusBadRequest {
			t.Errorf("%s: create status %d, want 400; body=%s", name, status, resp)
		}
	}

	create := func(key string, body map[string]any) string {
		t.Helper()
		status, resp := secretsReqKey(t, h, http.MethodPost, path, admin, key, body)
		if status != http.StatusCreated {
			t.Fatalf("%s: create %d %s", key, status, resp)
		}
		var got struct {
			ID                     string   `json:"id"`
			AllowedAccounts        []string `json:"allowed_accounts"`
			AccountBindingRequired bool     `json:"account_binding_required"`
		}
		if err := json.Unmarshal(resp, &got); err != nil {
			t.Fatal(err)
		}
		if got.AccountBindingRequired || len(got.AllowedAccounts) == 0 {
			t.Fatalf("%s: response does not show the binding: %s", key, resp)
		}
		return got.ID
	}
	awsID := create("c0072-aws", map[string]any{"name": "c0072-aws", "method": "aws_iid",
		"root_certs_pem": []string{string(certPEM(awsRoot)), string(certPEM(foreignAWSRoot))}, "allowed_accounts": []string{"111122223333"}})
	create("c0072-azure", map[string]any{"name": "c0072-azure", "method": "azure_imds",
		"root_certs_pem": []string{string(certPEM(azureRoot)), string(certPEM(foreignAzureRoot))}, "allowed_accounts": []string{strings.ToUpper(oursSub)}})

	issuer := seedScopedToken(t, h.store, h.tenant, "certs:issue", "certs:read")
	issue := func(key, method string, proof []byte) (int, []byte) {
		t.Helper()
		k, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		publicKeyPEM := string(crypto.MarshalPublicKeyPEM(k.Public().DER))
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attested-issuance", issuer, key, map[string]any{
			"method": method, "payload_base64": base64.StdEncoding.EncodeToString(proof),
			"public_key_pem": publicKeyPEM, "ttl_seconds": 600,
		})
	}
	if status, body := issue("c0072-aws-ours", "aws_iid", oursAWS); status != http.StatusCreated {
		t.Fatalf("own account: %d %s", status, body)
	}
	if status, body := issue("c0072-azure-ours", "azure_imds", oursAzure); status != http.StatusCreated {
		t.Fatalf("own subscription: %d %s", status, body)
	}

	if status, body := issue("c0072-aws-theirs", "aws_iid", foreignAWS); status == http.StatusCreated {
		t.Fatalf("a proof from another AWS account minted an identity: %s", body)
	}
	if status, body := issue("c0072-azure-theirs", "azure_imds", foreignAzure); status == http.StatusCreated {
		t.Fatalf("a proof from another Azure subscription minted an identity: %s", body)
	}

	// A source projected before the binding existed has no list. It must show
	// as needing review and accept nothing, including the tenant's own account.
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE workload_attester_trust_sources SET allowed_accounts=NULL WHERE tenant_id=$1 AND id=$2`, h.tenant, awsID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if status, body := issue("c0072-aws-legacy", "aws_iid", oursAWS); status == http.StatusCreated {
		t.Fatalf("an unbound legacy source still verified a proof: %s", body)
	}
	status, body := secretsReqKey(t, h, http.MethodGet, path+"/"+awsID, admin, "", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"account_binding_required":true`) {
		t.Fatalf("legacy source read = %d %s, want account_binding_required", status, body)
	}
}

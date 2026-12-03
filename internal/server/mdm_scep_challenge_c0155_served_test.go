// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/profile"
)

// C0155: unauthenticated requests to the dynamic challenge page must not spend
// the per-tenant bucket the legitimate MDM depends on. Only a request whose
// credential verified is charged to the tenant bucket.
func TestC0155ChallengePageJunkDoesNotSpendTenantBucket(t *testing.T) {
	h := newServedHarness(t, config.Protocols{
		SCEP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "C0155 challenge bucket tenant")
	storeServerTestProfile(t, h.store, h.tenant, "mac-scep", profile.CertificateProfile{
		Name: "mac-scep", AllowedProtocols: []string{"scep"},
		MaxValidity: profile.Duration(7 * 24 * time.Hour),
	})
	tok := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write")
	const username, password = "jamf-scep", "c0155 challenge credential"
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", tok, map[string]any{
		"name": "mdm/jamf/c0155", "value": username + ":" + password,
	}); status != http.StatusCreated {
		t.Fatalf("store credential: %d %s", status, body)
	}
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies", tok, map[string]any{ // #nosec G101 -- a secret:// reference in a test fixture
		"name": "c0155", "provider": "jamf", "scep_profile": "mac-scep",
		"scep_endpoint": h.ts.URL + "/scep/pkiclient.exe", "challenge_mode": "hmac-dynamic",
		"challenge_credential_ref": "secret://mdm/jamf/c0155", "enabled": true,
	})
	var policy struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(body, &policy) != nil {
		t.Fatalf("create policy = %d %s", status, body)
	}
	for _, probe := range []struct {
		policy, user, pass string
		want               int
	}{
		{policy.ID, username, "wrong", http.StatusUnauthorized},
		{"0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", username, password, http.StatusNotFound},
		{"not-a-policy-id", username, password, http.StatusNotFound},
	} {
		if code, _ := fetchMDMSCEPChallenge(t, h, probe.policy, probe.user, probe.pass); code != probe.want {
			t.Fatalf("junk probe %q = %d, want %d", probe.policy, code, probe.want)
		}
	}
	// With no refill the probe sees exactly what the junk requests left: a
	// full bucket must still admit its whole capacity.
	allowed, _, err := h.store.RateLimitTakeCost(context.Background(), h.tenant, mdmSCEPChallengeBucket,
		mdmSCEPChallengeCapacity, 0, mdmSCEPChallengeCapacity)
	if err != nil || !allowed {
		t.Fatalf("tenant challenge bucket was spent by unauthenticated requests: allowed=%v err=%v", allowed, err)
	}
}

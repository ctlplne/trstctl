// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/protocols/acme"
)

// M0084: a managed domain whose provider config allows only dns-persist-01 has
// no selectable dns-01 config, yet its CAA issuer is still enforced; and the
// absence of a dns-01 config is not itself a refusal.
func TestM0084DNSPersistOnlyDomainStillEnforcesCAA(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{
		ACME: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	})
	tok := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read")
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs", tok, map[string]any{
		"name": "persist-caa", "provider": "cloudflare", "zone": "caa.served.test",
		"credential_refs": map[string]any{ // #nosec G101 -- fabricated fixture reference, no value is real (CWE-798)
			"api_token_ref": "secret://dns/cloudflare/persist-caa",
		},
		"config":            map[string]any{"zone_id": "zone-persist-caa"},
		"allowed_methods":   []string{"dns-persist-01"},
		"caa_issuer_domain": "ca.served.test",
	})
	if status != http.StatusCreated {
		t.Fatalf("create dns-persist-only config = %d %s", status, body)
	}
	h.srv.acmeDNS01.caaResolver = c0412CAAResolver{
		"allowed.caa.served.test": {{Tag: "issue", Value: "ca.served.test"}},
		"denied.caa.served.test":  {{Tag: "issue", Value: "other-ca.example"}},
	}
	ctx := t.Context()
	if err := h.srv.acmeDNS01.CheckDNS01CAA(ctx, h.tenant, "allowed.caa.served.test"); err != nil {
		t.Fatalf("CAA naming the configured issuer was refused: %v", err)
	}
	err := h.srv.acmeDNS01.CheckDNS01CAA(ctx, h.tenant, "denied.caa.served.test")
	if err == nil || !strings.Contains(err.Error(), "live CAA policy rejected") {
		t.Fatalf("CAA naming another issuer: err = %v, want a live CAA refusal", err)
	}
	if strings.Contains(err.Error(), acme.ErrNoDNS01ProviderConfig.Error()) {
		t.Fatalf("refusal blamed the missing dns-01 config instead of CAA: %v", err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// A mounted HTTP handler can still have no issuer. Check exactly the view an
// authenticated operator receives, including a second tenant on the same node.
func TestServedProtocolAvailability(t *testing.T) {
	const other = "22222222-2222-2222-2222-222222222222"
	for _, mode := range []string{"off", "keys", "all"} {
		t.Run(mode, func(t *testing.T) {
			var protocols config.Protocols
			if mode != "off" {
				protocols.SPIFFE = config.SPIFFEProtocol{Enabled: true, TenantID: servedTestTenant, TrustDomain: "served.test", SocketPath: filepath.Join(t.TempDir(), "cp.sock")}
			}
			if mode == "all" {
				protocols.SSH = config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}
				protocols.SPIFFE.OIDCIssuerURL = "https://issuer.example.test"
			}
			h := newOperatingServedHarness(t, protocols)
			registerServedTenantID(t, h, other, "Independent tenant")
			for _, tenant := range []string{h.tenant, other} {
				token := seedScopedToken(t, h.store, tenant, "capabilities:read", "certs:read", "issuers:read", "issuers:write")
				status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/capabilities", token, nil)
				var view struct {
					Operations []struct {
						ID     string `json:"operation_id"`
						State  string `json:"state"`
						Code   string `json:"code"`
						Detail string `json:"detail"`
					} `json:"operations"`
				}
				if status != http.StatusOK || json.Unmarshal(raw, &view) != nil {
					t.Fatalf("capabilities HTTP %d", status)
				}
				type check struct {
					enabled bool
					path    string
				}
				full := mode == "all" && tenant == h.tenant
				keys := mode != "off" && tenant == h.tenant
				expected := map[string]check{
					"getProtocolProfile":      {false, "/api/v1/setup/protocols"},
					"activateProtocolProfile": {false, ""},
					"getSSHStatus":            {full, "/api/v1/ssh/status"},
					"getSSHKRLFleet":          {full, "/api/v1/ssh/krl/receipts"},
					"getOIDCIssuer":           {full, "/api/v1/workloads/oidc-issuer"},
					"listWorkloadJWTKeys":     {keys, "/api/v1/workloads/jwt-keys"},
					"rotateWorkloadJWTKey":    {keys, ""},
				}
				for _, op := range view.Operations {
					want, ok := expected[op.ID]
					if !ok {
						continue
					}
					delete(expected, op.ID)
					if want.enabled {
						if op.State != "allowed" && op.State != "scoped" {
							t.Errorf("configured %s is %s", op.ID, op.State)
						}
					} else if op.State != "unavailable" || op.Code != "dependency_not_configured" || op.Detail == "" {
						t.Errorf("%s advertised %s without a service for this tenant (bound=%v)", op.ID, op.State, tenant == h.tenant)
					}
					if want.path != "" {
						actual, _ := secretsReq(t, h, http.MethodGet, want.path, token, nil)
						expectedStatus := http.StatusOK
						if !want.enabled {
							expectedStatus = http.StatusNotFound
							if op.ID == "getSSHStatus" || op.ID == "getSSHKRLFleet" {
								expectedStatus = http.StatusServiceUnavailable
								if mode == "all" {
									expectedStatus = http.StatusForbidden
								}
							}
						}
						if actual != expectedStatus {
							t.Errorf("%s availability %v, actual HTTP %d", op.ID, want.enabled, actual)
						}
					}
				}
				if len(expected) > 0 {
					t.Fatalf("missing operation(s) %v", expected)
				}
			}
		})
	}
}

// Listing the catalog for an on-demand tenant must never create an exchange
// or call the signer. An uninitialized client makes an accidental call fail.
func TestProtocolAvailabilityHasNoProvisioningEffects(t *testing.T) {
	const other = "aaaaaaaa-1111-2222-3333-aaaaaaaaaaaa"
	const alias = "AAAAAAAA-1111-2222-3333-AAAAAAAAAAAA"
	sp := &spiffeProtocol{
		tenantID: servedTestTenant, trustDomain: "served.test", oidcIssuerBase: "https://issuer.example.test",
		jwtClient: new(signing.Client), allTenants: true,
	}
	s := &Server{protocols: &servedProtocols{spiffe: sp}, store: new(store.Store)}
	if !s.OIDCIssuerAvailable(other) || !s.WorkloadJWTKeysAvailable(other) || s.OIDCIssuerAvailable(alias) || !s.WorkloadJWTKeysAvailable(alias) {
		t.Fatal("incorrect lazy tenant or canonical URL eligibility")
	}
	if s.OIDCIssuerAvailable("") || s.WorkloadJWTKeysAvailable("") || s.OIDCIssuerAvailable("unknown") || s.WorkloadJWTKeysAvailable("unknown") {
		t.Fatal("unbound tenant was eligible for an exchange")
	}
	if sp.lazy != nil {
		t.Fatal("catalog inspection provisioned lazy state")
	}
	sp.allTenants = false
	if s.OIDCIssuerAvailable(other) || s.WorkloadJWTKeysAvailable(other) {
		t.Fatal("admitted tenant outside configuration")
	}
	sp.exchanges = map[string]*workloadExchange{other: {tenantID: other, jwtKeys: new(workloadJWTKeyRing)}}
	if !s.OIDCIssuerAvailable(other) || !s.WorkloadJWTKeysAvailable(other) {
		t.Fatal("configured exchange missing")
	}
	if !s.OIDCIssuerAvailable(servedTestTenant) || s.WorkloadJWTKeysAvailable(servedTestTenant) {
		t.Fatal("published issuer confused with key rotation")
	}
}

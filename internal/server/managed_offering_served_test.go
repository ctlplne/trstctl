// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/license/licensetest"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestServedManagedOfferingWithoutTheProviderServicesRefusesCAPMODEL02(t *testing.T) {
	community := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()})
	registerServedTenant(t, community, "Core managed offering fixture")
	communityToken := seedScopedToken(t, community.store, community.tenant, "access:read", "access:write")
	status, body := doBearer(t, community.ts, http.MethodGet, "/api/v1/managed-offering/status", communityToken, "", nil)
	if status != http.StatusOK {
		t.Fatalf("community status = %d body %s", status, body)
	}
	var communityStatus struct {
		Served                bool   `json:"served"`
		ProvisioningAvailable bool   `json:"provisioning_available"`
		DeploymentModel       string `json:"deployment_model"`
		ProviderPlaneMode     string `json:"provider_plane_mode"`
	}
	if err := json.Unmarshal(body, &communityStatus); err != nil {
		t.Fatalf("decode community managed offering status: %v", err)
	}
	if !communityStatus.Served || communityStatus.ProvisioningAvailable || communityStatus.DeploymentModel != orchestrator.ManagedOfferingDeploymentModel || communityStatus.ProviderPlaneMode != string(license.ModeOff) {
		t.Fatalf("community managed offering status = %+v", communityStatus)
	}
	status, body = doBearer(t, community.ts, http.MethodPost, "/api/v1/managed-offering/tenants", communityToken, "cap-model-02-community-deny", map[string]any{
		"tenant_id": "22222222-2222-4222-8222-222222222222",
		"name":      "Denied Hosted Tenant",
	})
	if status != http.StatusForbidden {
		t.Fatalf("community provision = %d body %s, want 403", status, body)
	}

	// A license alone switches nothing on: registering a customer is Provider code.
	licensed := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()}, func(d *Deps) {
		d.License = testManagedOfferingLicenseManager(t)
		d.ManagedOfferingProviderTenantID = servedTestTenant
	})
	registerServedTenant(t, licensed, "Provider without the Provider services")
	token := seedScopedTokenSubject(t, licensed.store, licensed.tenant, "provider-admin", "access:read", "access:write", "provider:tenants.provision")
	const hosted = "33333333-3333-4333-8333-333333333333"
	status, body = doBearer(t, licensed.ts, http.MethodPost, "/api/v1/managed-offering/tenants", token, "no-provider-services",
		map[string]any{"tenant_id": hosted, "name": "Hosted"})
	if status != http.StatusForbidden || !strings.Contains(string(body), "Provider plane needs a Provider license.") {
		t.Fatalf("provisioning without the Provider services = %d %s", status, body)
	}
	if _, err := licensed.store.GetTenant(t.Context(), hosted); err == nil {
		t.Fatal("a refused provision registered the tenant")
	}
	status, body = doBearer(t, licensed.ts, http.MethodGet, "/api/v1/managed-offering/status", token, "", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"provisioning_available":false`) {
		t.Fatalf("status without the Provider services = %d %s", status, body)
	}
}

func testManagedOfferingLicenseManager(t *testing.T) *license.Manager {
	t.Helper()
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatalf("generate license key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	raw, err := license.Sign(license.Claims{
		V: license.LicenseVersion, DeploymentEntitlement: licensetest.Entitlement(),
		ID:         "lic_test_managed_offering",
		Customer:   "Managed Provider",
		Tier:       license.TierProvider,
		TenantBand: 100,
		IssuedAt:   now.Add(-time.Hour),
		ExpiresAt:  now.Add(time.Hour),
	}, priv)
	if err != nil {
		t.Fatalf("sign provider license: %v", err)
	}
	path := filepath.Join(t.TempDir(), "provider-license.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write provider license: %v", err)
	}
	mgr, err := license.Load(path, [][]byte{pub})
	if err != nil {
		t.Fatalf("load provider license: %v", err)
	}
	return mgr
}

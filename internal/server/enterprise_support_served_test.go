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

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/license/licensetest"
)

func TestServedEnterpriseSupportCAPMODEL04EndToEnd(t *testing.T) {
	community := newOperatingServedHarness(t, config.Protocols{})
	communityToken := seedScopedToken(t, community.store, community.tenant, "access:read")
	status, body := doBearer(t, community.ts, http.MethodGet, "/api/v1/support/enterprise", communityToken, "", nil)
	if status != http.StatusOK {
		t.Fatalf("community enterprise support status = %d body %s", status, body)
	}
	var communityStatus struct {
		Served       bool   `json:"served"`
		Capability   string `json:"capability"`
		Tier         string `json:"tier"`
		SupportMode  string `json:"support_mode"`
		SupportTiers []struct {
			ID          string `json:"id"`
			LicenseMode string `json:"license_mode"`
		} `json:"support_tiers"`
	}
	if err := json.Unmarshal(body, &communityStatus); err != nil {
		t.Fatalf("decode community enterprise support status: %v", err)
	}
	if !communityStatus.Served || communityStatus.Capability != "CAP-MODEL-04" ||
		communityStatus.Tier != string(license.TierCommunity) || communityStatus.SupportMode != string(license.ModeOff) ||
		len(communityStatus.SupportTiers) != 0 {
		t.Fatalf("community enterprise support status = %+v", communityStatus)
	}
	if !strings.Contains(string(body), api.EnterpriseSupportUnlicensed) {
		t.Fatalf("community support posture does not say that contracted support needs a license: %s", body)
	}

	enterprise := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.License = testEnterpriseSupportLicenseManager(t)
		d.LicensedAPIOptionsFactory = func(editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			return []api.Option{api.WithEnterpriseSupportCatalog(stubSupportCatalog)}, nil
		}
	})
	enterpriseToken := seedScopedToken(t, enterprise.store, enterprise.tenant, "access:read")
	status, body = doBearer(t, enterprise.ts, http.MethodGet, "/api/v1/support/enterprise", enterpriseToken, "", nil)
	if status != http.StatusOK {
		t.Fatalf("enterprise support status = %d body %s", status, body)
	}
	var served struct {
		Served           bool     `json:"served"`
		Capability       string   `json:"capability"`
		Tier             string   `json:"tier"`
		LicenseState     string   `json:"license_state"`
		SupportMode      string   `json:"support_mode"`
		LicenseFeature   string   `json:"license_feature"`
		ContractBoundary string   `json:"contract_boundary"`
		EvidenceRefs     []string `json:"evidence_refs"`
		SupportTiers     []struct {
			ID                 string `json:"id"`
			Name               string `json:"name"`
			Coverage           string `json:"coverage"`
			InitialResponseSLA string `json:"initial_response_sla"`
			UpdateCadenceSLA   string `json:"update_cadence_sla"`
			Escalation         string `json:"escalation"`
			LicenseMode        string `json:"license_mode"`
			ContractBoundary   string `json:"contract_boundary"`
		} `json:"support_tiers"`
		SLATargets []struct {
			Severity           string `json:"severity"`
			AppliesTo          string `json:"applies_to"`
			InitialResponseSLA string `json:"initial_response_sla"`
			UpdateCadenceSLA   string `json:"update_cadence_sla"`
			TargetRestore      string `json:"target_restore"`
			Escalation         string `json:"escalation"`
		} `json:"sla_targets"`
		ProfessionalServices []struct {
			ID              string   `json:"id"`
			Name            string   `json:"name"`
			EngagementModel string   `json:"engagement_model"`
			Deliverables    []string `json:"deliverables"`
		} `json:"professional_services"`
	}
	if err := json.Unmarshal(body, &served); err != nil {
		t.Fatalf("decode enterprise support status: %v", err)
	}
	if !served.Served || served.Capability != "CAP-MODEL-04" || served.Tier != string(license.TierEnterprise) ||
		served.LicenseState != string(license.StateActive) || served.SupportMode != string(license.ModeEnabled) ||
		served.LicenseFeature != string(license.FeatureHASupport) {
		t.Fatalf("enterprise support status = %+v", served)
	}
	if served.ContractBoundary == "" || len(served.EvidenceRefs) < 4 {
		t.Fatalf("enterprise support contract/evidence missing: %+v", served)
	}
	// The catalog's content is checked beside it; here, that core serves what
	// the license attached, under the license's mode.
	if len(served.SupportTiers) != 1 || served.SupportTiers[0].ID != "stub" || served.SupportTiers[0].LicenseMode != string(license.ModeEnabled) ||
		len(served.SLATargets) != 1 || len(served.ProfessionalServices) != 1 {
		t.Fatalf("attached support catalog not served: %+v", served)
	}
}

func stubSupportCatalog(mode license.Mode) api.EnterpriseSupportCatalog {
	return api.EnterpriseSupportCatalog{
		Tiers:                []api.EnterpriseSupportTier{{ID: "stub", LicenseMode: mode}},
		SLATargets:           []api.EnterpriseSupportSLATarget{{Severity: "P1"}},
		ProfessionalServices: []api.EnterpriseProfessionalService{{ID: "stub"}},
	}
}

func testEnterpriseSupportLicenseManager(t *testing.T) *license.Manager {
	t.Helper()
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatalf("generate license key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	raw, err := license.Sign(license.Claims{
		V: license.LicenseVersion, DeploymentEntitlement: licensetest.Entitlement(),
		ID:        "lic_test_enterprise_support",
		Customer:  "Enterprise Support Customer",
		Tier:      license.TierEnterprise,
		IssuedAt:  now.Add(-time.Hour),
		ExpiresAt: now.Add(time.Hour),
	}, priv)
	if err != nil {
		t.Fatalf("sign enterprise support license: %v", err)
	}
	path := filepath.Join(t.TempDir(), "enterprise-support-license.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write enterprise support license: %v", err)
	}
	mgr, err := license.Load(path, [][]byte{pub})
	if err != nil {
		t.Fatalf("load enterprise support license: %v", err)
	}
	return mgr
}

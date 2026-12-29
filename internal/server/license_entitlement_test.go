// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/license/licensetest"
)

func TestAUD56ProductionCompositionBindsConfiguredLicenseEnvironment(t *testing.T) {
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	raw, err := license.Sign(license.Claims{
		V: license.LicenseVersion, ID: "lic-server-aud56", Customer: "Acme", Tier: license.TierEnterprise,
		IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
		DeploymentEntitlement: licensetest.Entitlement(),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "license.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.License = config.License{File: path, InstallID: licensetest.StageInstallID}

	manager, err := loadConfiguredLicense(cfg, [][]byte{pub})
	if err != nil {
		t.Fatal(err)
	}
	posture := manager.Info().DeploymentEntitlement
	if posture == nil || posture.Environment != license.EnvironmentNonProduction || posture.ProductionUnitsConsumed != 0 {
		t.Fatalf("production composition served posture = %+v", posture)
	}

	ctx := context.Background()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Build(ctx, Deps{Store: st, Log: log, License: manager})
	if err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	httpServer := httptest.NewServer(srv.Handler())
	t.Cleanup(httpServer.Close)
	var servedLicenseID string
	editions := func(bearer string) *license.DeploymentEntitlementInfo {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/api/v1/editions", nil)
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		response, err := http.DefaultClient.Do(req) // #nosec G107 -- fixed localhost-only assembled-test server (CWE-918)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := response.Body.Close(); err != nil {
				t.Errorf("close editions response: %v", err)
			}
		}()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET editions = %d", response.StatusCode)
		}
		var served struct {
			LicenseID             string                             `json:"license_id"`
			DeploymentEntitlement *license.DeploymentEntitlementInfo `json:"deployment_entitlement"`
		}
		if err := json.NewDecoder(response.Body).Decode(&served); err != nil {
			t.Fatal(err)
		}
		servedLicenseID = served.LicenseID
		return served.DeploymentEntitlement
	}
	// C0299: an unauthenticated caller does not learn the deployment binding.
	if anon := editions(""); anon != nil || servedLicenseID != "" {
		t.Fatalf("unauthenticated editions disclosed the deployment binding: %+v, license id %q", anon, servedLicenseID)
	}
	token := seedScopedToken(t, st, servedTestTenant, "issuers:read")
	if got := editions(token); got == nil || got.DeploymentID != licensetest.StageInstallID || got.ProductionUnitsConsumed != 0 {
		t.Fatalf("assembled editions posture = %+v", got)
	}
	if servedLicenseID != "lic-server-aud56" {
		t.Fatalf("a signed-in caller's editions license_id = %q, want the signed license's id", servedLicenseID)
	}

	// The same license file on an installation it does not name.
	cfg.License.InstallID = licensetest.OtherInstallID
	if _, err := loadConfiguredLicense(cfg, [][]byte{pub}); err == nil || !strings.Contains(err.Error(), "is not named in the license") {
		t.Fatalf("production composition copied-license error = %v", err)
	}
}

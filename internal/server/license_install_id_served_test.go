// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/license"
)

// C0432: startup mints the installation ID once, a license must name that ID,
// and the recorded clock floor outlives a host clock set back.
func TestC0432StartupMintsTheInstallIDAndBindsTheLicenseToIt(t *testing.T) {
	ctx := context.Background()
	st := newServerTestStore(t)
	if _, err := st.SystemPool().Exec(ctx, `DELETE FROM installation_identity`); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{pub}

	// First start, no license: the free edition, with a minted ID.
	cfg := config.Default()
	free, stop, err := loadInstallationLicense(ctx, cfg, st, keys, logger)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	installID := cfg.License.InstallID
	if !license.ValidInstallID(installID) || free.Info().InstallID != installID || free.State() != license.StateCommunity {
		t.Fatalf("first start: install id %q, info %+v, state %s", installID, free.Info(), free.State())
	}

	now := time.Now().UTC().Truncate(time.Second)
	sign := func(name, production string, expires time.Time) string {
		t.Helper()
		raw, err := license.Sign(license.Claims{
			V: license.LicenseVersion, ID: name, Customer: "Acme", Tier: license.TierEnterprise,
			IssuedAt: now.Add(-time.Hour), ExpiresAt: expires,
			DeploymentEntitlement: &license.DeploymentEntitlement{ProductionDeploymentID: production, NonProductionAllowance: license.BundledNonProductionDeployments},
		}, priv)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// A license signed for another installation is refused here.
	other, err := license.NewInstallID()
	if err != nil {
		t.Fatal(err)
	}
	cfg = config.Default()
	cfg.License.File = sign("lic-other", other, now.Add(time.Hour))
	if _, _, err := loadInstallationLicense(ctx, cfg, st, keys, logger); err == nil || !strings.Contains(err.Error(), "is not named in the license") {
		t.Fatalf("a copied license loaded on another installation: %v", err)
	}

	// The license that names this installation loads, on the same ID.
	cfg = config.Default()
	cfg.License.File = sign("lic-here", installID, now.Add(time.Hour))
	bound, stop, err := loadInstallationLicense(ctx, cfg, st, keys, logger)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if cfg.License.InstallID != installID {
		t.Fatalf("a later start changed the installation ID: %q then %q", installID, cfg.License.InstallID)
	}
	if bound.State() != license.StateActive || bound.Tier() != license.TierEnterprise {
		t.Fatalf("bound license state=%s tier=%s", bound.State(), bound.Tier())
	}
	if posture := bound.Info().DeploymentEntitlement; posture == nil || posture.Environment != license.EnvironmentProduction {
		t.Fatalf("the signed slot did not decide the environment: %+v", posture)
	}

	// The installation has seen a time past the license's end plus grace. The
	// host clock now reads earlier; the license stays lapsed.
	seen := now.Add(time.Hour + license.GracePeriod + time.Hour)
	if _, err := st.AdvanceInstallationClockFloor(ctx, seen); err != nil {
		t.Fatal(err)
	}
	cfg = config.Default()
	cfg.License.File = sign("lic-here-again", installID, now.Add(time.Hour))
	lapsed, stop, err := loadInstallationLicense(ctx, cfg, st, keys, logger)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if lapsed.State() != license.StateReadOnly || !cfg.License.ClockFloor.Equal(seen) {
		t.Fatalf("after a clock rollback: state=%s floor=%v, want read_only at %v", lapsed.State(), cfg.License.ClockFloor, seen)
	}
}

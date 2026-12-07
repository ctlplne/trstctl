// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/license/licensetest"
)

// signedLocalLicense returns a license for tier whose validity window ends at
// expires, loaded through the same verifier the served path uses.
func signedLocalLicense(t *testing.T, tier license.Tier, expires time.Time) *license.Manager {
	t.Helper()
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := license.Sign(license.Claims{
		V: license.LicenseVersion, DeploymentEntitlement: licensetest.Entitlement(), ID: "lic_local_" + string(tier),
		Customer: "Acme", Tier: tier, IssuedAt: expires.Add(-90 * 24 * time.Hour), ExpiresAt: expires,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "license.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	lic, err := license.Load(path, [][]byte{pub})
	if err != nil {
		t.Fatal(err)
	}
	return lic
}

// `trstctl provider-grant` is a Provider-tier command: it must fail closed,
// naming provider_plane, unless the license is active and carries the feature.
// A passing gate reaches RunGrantCommand, which rejects the empty arguments
// before it opens any database.
func TestProviderGrantLocalCommandIsGatedOnTheProviderPlane(t *testing.T) {
	future := time.Now().Add(30 * 24 * time.Hour)
	past := time.Date(2026, 6, 27, 12, 0, 0, 0, time.UTC) // far beyond the grace period
	loadErr := errors.New("installation id unavailable")
	for _, tc := range []struct {
		name    string
		lic     *license.Manager
		loadErr error
		gated   bool
	}{
		{"community", license.Community(), nil, true},
		{"enterprise active lacks provider_plane", signedLocalLicense(t, license.TierEnterprise, future), nil, true},
		{"provider expired is read-only", signedLocalLicense(t, license.TierProvider, past), nil, true},
		{"license cannot be loaded", nil, loadErr, true},
		{"provider active", signedLocalLicense(t, license.TierProvider, future), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := localCommandLicense
			localCommandLicense = func(context.Context, *config.Config) (*license.Manager, error) { return tc.lic, tc.loadErr }
			t.Cleanup(func() { localCommandLicense = prev })

			var stdout, stderr bytes.Buffer
			handled, err := eeLocalCommand(t.Context(), []string{"provider-grant"},
				func(string) string { return "" }, &stdout, &stderr)
			if !handled {
				t.Fatal("provider-grant was not handled")
			}
			if err == nil {
				t.Fatal("provider-grant with no arguments cannot succeed")
			}
			refused := strings.Contains(err.Error(), string(license.FeatureProviderPlane))
			if tc.gated && !refused {
				t.Fatalf("provider-grant ran without an active provider_plane license: %v", err)
			}
			if !tc.gated && refused {
				t.Fatalf("an active Provider license was refused: %v", err)
			}
		})
	}
}

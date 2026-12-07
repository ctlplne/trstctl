// SPDX-License-Identifier: BUSL-1.1

// Package licensetest holds fixtures for tests that need a signed license.
package licensetest

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/license"
)

// Fixed installation IDs for tests. InstallID is the production slot of
// Entitlement; StageInstallID is its one non-production slot; OtherInstallID
// is named by no fixture.
const (
	InstallID      = "tci-00000000000000000000000000000001"
	StageInstallID = "tci-00000000000000000000000000000002"
	OtherInstallID = "tci-0000000000000000000000000000000f"
)

// Entitlement names InstallID as production and StageInstallID as
// non-production.
func Entitlement() *license.DeploymentEntitlement {
	return &license.DeploymentEntitlement{
		ProductionDeploymentID:     InstallID,
		NonProductionDeploymentIDs: []string{StageInstallID},
		NonProductionAllowance:     license.BundledNonProductionDeployments,
	}
}

// LDFlag is the linker flag that bakes InstallID into a test-built binary,
// the way an evaluation image carries its own ID, so a license signed for
// Entitlement matches the binary's installation.
func LDFlag() string {
	return "-X trstctl.com/trstctl/internal/license.builtinInstallID=" + InstallID
}

// SignerLicenseKey is a throwaway license-signing key together with the
// linker flags that make a test-built binary trust it and adopt InstallID as
// its own, so a real signer or control plane built with LDFlags accepts any
// license the key signs through --license. The gate is never bypassed: the
// binary verifies the signature like any release build.
type SignerLicenseKey struct {
	LDFlags string
	private []byte
}

// SignerLicense is one signed license file and the key that signed it.
type SignerLicense struct {
	File    string
	LDFlags string
}

// NewSignerLicenseKey mints a throwaway Ed25519 license-signing key.
func NewSignerLicenseKey(t testing.TB) *SignerLicenseKey {
	t.Helper()
	privateKey, publicKey, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	return &SignerLicenseKey{
		private: privateKey,
		LDFlags: "-X trstctl.com/trstctl/internal/license.builtinPubKeysB64=" +
			base64.StdEncoding.EncodeToString(publicKey) + " " + LDFlag(),
	}
}

// Write signs a license for Entitlement with the tier and validity window and
// writes it to path.
func (k *SignerLicenseKey) Write(t testing.TB, path string, tier license.Tier, issuedAt, expiresAt time.Time) {
	t.Helper()
	raw, err := license.Sign(license.Claims{
		V: license.LicenseVersion, DeploymentEntitlement: Entitlement(), ID: "lic_signer_test",
		Customer: "Signer test", Tier: tier, IssuedAt: issuedAt, ExpiresAt: expiresAt,
	}, k.private)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// ActiveEnterpriseSignerLicense is an Enterprise license valid now, in dir.
func ActiveEnterpriseSignerLicense(t testing.TB, dir string) SignerLicense {
	t.Helper()
	key := NewSignerLicenseKey(t)
	path := filepath.Join(dir, "license.json")
	now := time.Now().UTC()
	key.Write(t, path, license.TierEnterprise, now.Add(-time.Hour), now.Add(24*time.Hour))
	return SignerLicense{File: path, LDFlags: key.LDFlags}
}

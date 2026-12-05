// SPDX-License-Identifier: BUSL-1.1

package license

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

func TestAUD56SignedDeploymentEntitlementBindsProductionAndNonProduction(t *testing.T) {
	priv, pub := testKeypair(t)
	now := time.Date(2026, 8, 13, 8, 0, 0, 0, time.UTC)
	raw, err := Sign(testClaims(TierEnterprise, now.Add(365*24*time.Hour)), priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "license.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name        string
		identity    DeploymentIdentity
		wantEnv     Environment
		wantUnits   int
		wantErrPart string
	}{
		{
			name:     "production consumes one production unit",
			identity: DeploymentIdentity{ID: testProdID, Environment: EnvironmentProduction},
			wantEnv:  EnvironmentProduction, wantUnits: 1,
		},
		{
			name:     "staging is bundled and consumes no production unit",
			identity: DeploymentIdentity{ID: testStageID, Environment: EnvironmentNonProduction},
			wantEnv:  EnvironmentNonProduction,
		},
		{
			name:     "the signed slot decides the environment when none is stated",
			identity: DeploymentIdentity{ID: testDevID},
			wantEnv:  EnvironmentNonProduction,
		},
		{
			name:        "production installation cannot claim non production",
			identity:    DeploymentIdentity{ID: testProdID, Environment: EnvironmentNonProduction},
			wantErrPart: "is licensed as production",
		},
		{
			name:        "non production installation cannot claim production",
			identity:    DeploymentIdentity{ID: testStageID, Environment: EnvironmentProduction},
			wantErrPart: "is licensed as non_production",
		},
		{
			name:        "an installation the license does not name is refused",
			identity:    DeploymentIdentity{ID: testShadowID},
			wantErrPart: "is not named in the license",
		},
		{name: "missing installation id is refused", wantErrPart: "installation id is required"},
		{
			name:        "an operator-chosen name is not an installation id",
			identity:    DeploymentIdentity{ID: "acme-prod"},
			wantErrPart: "must be an installation ID",
		},
		{
			name:        "unknown runtime environment is refused",
			identity:    DeploymentIdentity{ID: testStageID, Environment: "staging"},
			wantErrPart: "environment must be production or non_production",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, err := LoadForDeployment(path, [][]byte{pub}, tc.identity)
			if tc.wantErrPart != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrPart) {
					t.Fatalf("LoadForDeployment() error = %v, want contains %q", err, tc.wantErrPart)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			posture := manager.Info().DeploymentEntitlement
			if posture == nil {
				t.Fatal("served deployment entitlement is absent")
			}
			if posture.DeploymentID != tc.identity.ID || posture.Environment != tc.wantEnv {
				t.Fatalf("served identity = %+v, want %s as %s", posture, tc.identity.ID, tc.wantEnv)
			}
			if posture.ProductionUnitsConsumed != tc.wantUnits || posture.NonProductionSlotsRemaining != 0 ||
				posture.BundledNonProductionDeployments != 3 {
				t.Fatalf("served entitlement truth = %+v", posture)
			}
		})
	}
}

func TestAUD56SignedEntitlementValidationRejectsOverAllocationAndAmbiguity(t *testing.T) {
	priv, pub := testKeypair(t)
	now := time.Date(2026, 8, 13, 8, 0, 0, 0, time.UTC)
	base := testClaims(TierEnterprise, now.Add(time.Hour))
	extra := "tci-000000000000000000000000000000a4"

	for name, entitlement := range map[string]*DeploymentEntitlement{
		"missing entitlement":   nil,
		"missing production id": {NonProductionAllowance: 3},
		"wrong allowance":       {ProductionDeploymentID: testProdID, NonProductionAllowance: 2},
		"too many non production deployments": {
			ProductionDeploymentID: testProdID, NonProductionAllowance: 3,
			NonProductionDeploymentIDs: []string{testStageID, testDevID, testTestID, extra},
		},
		"duplicate non production deployment": {
			ProductionDeploymentID: testProdID, NonProductionAllowance: 3,
			NonProductionDeploymentIDs: []string{testStageID, testStageID},
		},
		"production repeated as non production": {
			ProductionDeploymentID: testProdID, NonProductionAllowance: 3,
			NonProductionDeploymentIDs: []string{testProdID},
		},
		"an operator-chosen name as the production id": {
			ProductionDeploymentID: "acme-prod", NonProductionAllowance: 3,
		},
		"an upper-case installation id": {
			ProductionDeploymentID: "tci-000000000000000000000000000000A0", NonProductionAllowance: 3,
		},
	} {
		t.Run(name, func(t *testing.T) {
			claims := base
			claims.DeploymentEntitlement = entitlement
			raw, err := Sign(claims, priv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(raw, [][]byte{pub}); err == nil {
				t.Fatal("Verify() accepted an ambiguous or under-entitled signed claim")
			}
		})
	}
}

// C0432: versions 1 and 2 are refused with an answer that says what to ask
// for, and expiry still leaves the core path alone.
func TestC0432OlderLicenseVersionsAreRefusedAndExpiryPreservesCore(t *testing.T) {
	priv, pub := testKeypair(t)
	expires := time.Date(2026, 8, 13, 8, 0, 0, 0, time.UTC)
	for _, version := range []int{1, 2} {
		claims := testClaims(TierEnterprise, expires)
		claims.V = version
		if version == 1 {
			claims.DeploymentEntitlement = nil
		}
		raw, err := Sign(claims, priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(raw, [][]byte{pub}); err == nil || !strings.Contains(err.Error(), "no longer accepted") ||
			!strings.Contains(err.Error(), "license install-id") {
			t.Fatalf("version %d license error = %v", version, err)
		}
	}
	manager := managerAt(t, testClaims(TierEnterprise, expires), priv, pub, expires.Add(GracePeriod+time.Hour))
	if manager.State() != StateReadOnly || manager.Mode(FeatureGovernance) != ModeReadOnly {
		t.Fatalf("expired commercial posture = state %s mode %s", manager.State(), manager.Mode(FeatureGovernance))
	}
	if Community().State() != StateCommunity {
		t.Fatal("commercial expiry must not remove or disable the core license path")
	}
}

// C0432: a license is not honored before its issue time, and the recorded
// clock floor keeps an expired license expired when the system clock is set
// back.
func TestC0432NotBeforeAndClockFloor(t *testing.T) {
	priv, pub := testKeypair(t)
	expires := time.Date(2027, 8, 13, 8, 0, 0, 0, time.UTC)
	claims := testClaims(TierEnterprise, expires)
	issued := claims.IssuedAt

	early := managerAt(t, claims, priv, pub, issued.Add(-ClockSkewAllowance-time.Minute))
	if !early.NotYetValid() || early.State() != StateReadOnly || early.Mode(FeatureGovernance) != ModeReadOnly {
		t.Fatalf("a license ahead of its issue time: not_yet_valid=%v state=%s", early.NotYetValid(), early.State())
	}
	if info := early.Info(); !info.NotYetValid || info.NotBefore == nil || !info.NotBefore.Equal(issued) {
		t.Fatalf("served not-before = %+v", info)
	}
	skewed := managerAt(t, claims, priv, pub, issued.Add(-ClockSkewAllowance+time.Minute))
	if skewed.NotYetValid() || skewed.State() != StateActive {
		t.Fatalf("a clock within the skew allowance: not_yet_valid=%v state=%s", skewed.NotYetValid(), skewed.State())
	}

	// The system clock reads a day when the license was active, but this
	// installation has already recorded a time past the grace period.
	rolledBack := managerAt(t, claims, priv, pub, expires.Add(-time.Hour))
	if rolledBack.State() != StateActive {
		t.Fatalf("state before any floor = %s", rolledBack.State())
	}
	rolledBack.SetClockFloor(expires.Add(GracePeriod + time.Hour))
	if rolledBack.State() != StateReadOnly {
		t.Fatalf("state with the clock set back behind the floor = %s, want read_only", rolledBack.State())
	}
	rolledBack.SetClockFloor(expires.Add(-2 * time.Hour))
	if rolledBack.State() != StateReadOnly {
		t.Fatal("a lower floor replaced a higher one")
	}
	// A floor ahead of the issue time also ends a not-yet-valid reading.
	early.SetClockFloor(issued.Add(time.Hour))
	if early.NotYetValid() || early.State() != StateActive {
		t.Fatalf("state after the floor passed the issue time = %s", early.State())
	}
}

func TestC0432InstallIDsAreMintedRandomAndWellFormed(t *testing.T) {
	a, err := NewInstallID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewInstallID()
	if err != nil {
		t.Fatal(err)
	}
	if a == b || !ValidInstallID(a) || !ValidInstallID(b) {
		t.Fatalf("minted ids %q %q", a, b)
	}
	for _, bad := range []string{"", "acme-prod", "tci-", "tci-00", "tci-0000000000000000000000000000000g", "TCI-00000000000000000000000000000001", a + "0"} {
		if ValidInstallID(bad) {
			t.Fatalf("%q accepted as an installation id", bad)
		}
	}
}

func FuzzAUD56VerifyBoundLicense(f *testing.F) {
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		f.Fatal(err)
		return
	}
	now := time.Date(2026, 8, 13, 8, 0, 0, 0, time.UTC)
	valid, err := Sign(Claims{
		V: LicenseVersion, ID: "fuzz-license", Customer: "Fuzz", Tier: TierEnterprise,
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		DeploymentEntitlement: &DeploymentEntitlement{
			ProductionDeploymentID:     testProdID,
			NonProductionDeploymentIDs: []string{testStageID},
			NonProductionAllowance:     BundledNonProductionDeployments,
		},
	}, priv)
	if err != nil {
		f.Fatal(err)
		return
	}
	f.Add(valid)
	f.Add([]byte(`{"payload":"","signature":""}`))
	f.Add([]byte("not-json"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		claims, err := Verify(raw, [][]byte{pub})
		if err != nil {
			return
		}
		if claims.V != LicenseVersion || claims.DeploymentEntitlement == nil {
			t.Fatalf("accepted claims lost the signed entitlement: %+v", claims)
		}
	})
}

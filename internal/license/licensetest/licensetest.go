// SPDX-License-Identifier: BUSL-1.1

// Package licensetest holds fixtures for tests that need a signed license.
package licensetest

import "trstctl.com/trstctl/internal/license"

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

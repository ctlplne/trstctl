// SPDX-License-Identifier: BUSL-1.1

// Command federationlicense writes a throwaway Enterprise license for the
// federation rehearsal and prints the linker flags that make a rehearsal build
// trust it. A release build trusts only the release key.
package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/license"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: federationlicense <license file to write>")
		os.Exit(2)
	}
	if err := write(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "federationlicense:", err)
		os.Exit(1)
	}
}

func write(path string) error {
	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		return err
	}
	defer secret.Wipe(private)
	const installID = "tci-00000000000000000000000000000001"
	now := time.Now().UTC()
	raw, err := license.Sign(license.Claims{
		V: license.LicenseVersion, ID: "lic_federation_rehearsal", Customer: "Federation rehearsal",
		Tier: license.TierEnterprise, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour),
		DeploymentEntitlement: &license.DeploymentEntitlement{
			ProductionDeploymentID: installID, NonProductionAllowance: license.BundledNonProductionDeployments,
		},
	}, private)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil { // #nosec G703 -- the file that the rehearsal names (CWE-22)
		return err
	}
	fmt.Printf("-X trstctl.com/trstctl/internal/license.builtinPubKeysB64=%s -X trstctl.com/trstctl/internal/license.builtinInstallID=%s\n",
		base64.StdEncoding.EncodeToString(public), installID)
	return nil
}

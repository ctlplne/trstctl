// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

// withLicensedHSMCustody is the attach seam's answer under an active license.
func withLicensedHSMCustody(d *Deps) { d.OfflineHSMCustody = func() bool { return true } }

// An offline site may keep its CA key in an HSM only with a license; every
// other kind of custody never needs one. The lapsed case is proved on the served
// path in TestServedSmartCardHSMEdgeKeyAttestedByItsDeviceA175L3.
func TestOfflineSiteHSMCustodyNeedsALicense(t *testing.T) {
	ctx := context.Background()
	unlicensed := &edgeDelegationService{}
	if err := unlicensed.checkHSMCustody(ctx, "tenant", "tpm2", "aa"); err != nil {
		t.Fatalf("TPM custody without a license = %v", err)
	}
	if err := unlicensed.checkHSMCustody(ctx, "tenant", "software", "aa"); err != nil {
		t.Fatalf("software custody without a license = %v", err)
	}
	if err := unlicensed.checkHSMCustody(ctx, "tenant", "pkcs11", "aa"); !errors.Is(err, api.ErrEdgeDelegationRefused) {
		t.Fatalf("HSM custody without a license = %v, want refused", err)
	}
}

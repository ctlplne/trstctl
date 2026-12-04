// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// C0497: the legacy fleet-reissuance lane hands this reason to revocation.publish,
// which rejects anything that is not an RFC 5280 reason name.
func TestC0497FleetLegacyRevocationReasonIsRFC5280(t *testing.T) {
	if !crypto.IsValidRevocationReason(fleetLegacyRevocationReason) {
		t.Fatalf("%q is not a valid revocation reason", fleetLegacyRevocationReason)
	}
}

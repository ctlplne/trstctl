// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"
)

// TestC0470TSARevocationRefusesRemoveFromCRL proves the CRL delta reason
// cannot be used to revoke or rotate out a TSA certificate.
func TestC0470TSARevocationRefusesRemoveFromCRL(t *testing.T) {
	for _, reason := range []string{"removeFromCRL", " removefromcrl "} {
		err := refuseRemoveFromCRLReason(reason)
		if ae, ok := err.(*apiError); !ok || ae.status != http.StatusBadRequest {
			t.Fatalf("reason %q: err = %v, want a 400", reason, err)
		}
	}
	for _, reason := range []string{"", "keyCompromise", "superseded"} {
		if err := refuseRemoveFromCRLReason(reason); err != nil {
			t.Fatalf("reason %q refused: %v", reason, err)
		}
	}
}

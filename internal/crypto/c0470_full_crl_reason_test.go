// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"testing"
	"time"
)

// C0470: removeFromCRL is a delta-CRL operation. A full CRL built from a record
// that carries code 8 lists the serial as revoked with no reason, so no consumer
// reads it as not revoked; a delta CRL keeps the code.
func TestFullCRLNeverPublishesRemoveFromCRLC0470(t *testing.T) {
	caDER, signer := caForRevocation(t)
	now := time.Now()
	revoked := []RevokedSerial{
		{Serial: "c0470a", RevokedAt: now, Reason: 8},
		{Serial: "c0470b", RevokedAt: now, Reason: 1},
	}
	reasons := func(opts CRLOptions) map[string]int {
		t.Helper()
		der, err := CreateCRLWithOptions(caDER, signer, revoked, 3, now, now.Add(time.Hour), opts)
		if err != nil {
			t.Fatal(err)
		}
		info, err := ParseCRL(der, caDER)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, r := range info.Revoked {
			out[r.Serial] = r.Reason
		}
		return out
	}
	full := reasons(CRLOptions{})
	if reason, listed := full["c0470a"]; !listed || reason != 0 {
		t.Fatalf("full CRL entry for a code 8 record = (%d, listed %t), want listed with no reason", reason, listed)
	}
	if full["c0470b"] != 1 {
		t.Fatalf("full CRL changed another reason: %d", full["c0470b"])
	}
	if delta := reasons(CRLOptions{DeltaBaseNumber: 2}); delta["c0470a"] != 8 {
		t.Fatalf("delta CRL reason = %d, want removeFromCRL kept", delta["c0470a"])
	}
}

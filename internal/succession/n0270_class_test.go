// SPDX-License-Identifier: BUSL-1.1

package succession_test

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/succession"
)

// N0270: the class recorded for a cutover follows the successor's algorithm.
func TestN0270PostureClassFollowsAlgorithm(t *testing.T) {
	if got := succession.PostureClassOf(crypto.RSA2048); got != succession.ClassClassical {
		t.Fatalf("RSA-2048 class = %q", got)
	}
	if got := succession.PostureClassOf(crypto.Algorithm("ML-DSA-65")); got != succession.ClassPurePQ {
		t.Fatalf("ML-DSA-65 class = %q", got)
	}
	if got := succession.PostureClassOf(crypto.Algorithm("nonexistent")); got == succession.ClassPurePQ {
		t.Fatal("an unknown algorithm was classed pure-PQC")
	}
}

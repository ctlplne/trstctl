// SPDX-License-Identifier: BUSL-1.1

package keyposture

import "testing"

// A row that kept only the key size and the signature algorithm is still rated: RSA below
// the floor and a SHA-1 signature are weak, a sound pair is not.
func TestRateRecordedFactsFindsWeakKeysFromTheirFacts(t *testing.T) {
	if v := RateRecordedFacts("CN=CA", "RSA", 1024, "SHA256-RSA"); !v.Weak() {
		t.Fatalf("RSA-1024 was not rated weak: %+v", v)
	}
	if v := RateRecordedFacts("CN=CA", "RSA", 2048, "SHA1-RSA"); !v.Weak() {
		t.Fatalf("a SHA-1 signature was not rated weak: %+v", v)
	}
	if v := RateRecordedFacts("CN=CA", "RSA", 2048, "SHA256-RSA"); v.Weak() {
		t.Fatalf("RSA-2048 with SHA-256 was rated weak: %+v", v)
	}
}

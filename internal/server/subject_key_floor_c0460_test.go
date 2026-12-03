// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// C0460: issuance that binds no certificate profile still refuses a subject key
// below the RSA 2048-bit and ECDSA 256-bit floors.
func TestC0460SubjectKeyFloorWithoutProfile(t *testing.T) {
	for _, tc := range []struct {
		alg  string
		bits int
		ok   bool
	}{
		{"RSA", 1024, false}, {"RSA", 2047, false}, {"RSA", 2048, true}, {"RSA", 4096, true},
		{"ECDSA", 224, false}, {"ECDSA", 256, true}, {"ECDSA", 384, true},
		{"Ed25519", 256, true}, {"unknown", 0, true},
	} {
		if err := subjectKeyBelowFloor(tc.alg, tc.bits); (err == nil) != tc.ok {
			t.Errorf("%s-%d: err = %v, want ok=%v", tc.alg, tc.bits, err, tc.ok)
		}
	}
}

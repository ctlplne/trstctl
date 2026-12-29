// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// A site that has an RSA key and gets an ECDSA key changes its key type, and the review says so;
// a site that keeps its type does not.
func TestEndpointKeyTypeChangesIsTrueOnlyForAnotherType(t *testing.T) {
	for _, tc := range []struct {
		current, next string
		want          bool
	}{
		{"RSA 2048", "ECDSA P-256", true},
		{"ECDSA 256", "ECDSA P-256", false},
		{"ECDSA 384", "ECDSA P-256", false},
		{"RSA 3072", "ML-DSA-65", true},
		{"ML-DSA-65", "ML-DSA-65", false},
	} {
		if got := endpointKeyTypeChanges(tc.current, tc.next); got != tc.want {
			t.Errorf("%q to %q: changes = %v, want %v", tc.current, tc.next, got, tc.want)
		}
	}
}

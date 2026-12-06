// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// A composite ML-DSA leaf is a hybrid for planning: quantum-safe today, and its
// move to pure ML-DSA is a cutover relying parties acknowledge first.
func TestCompositeLabelsAreHybridForPlanning(t *testing.T) {
	for _, algorithm := range crypto.CompositeAlgorithms() {
		if !IsHybridAlgorithm(string(algorithm)) {
			t.Errorf("%s is not planned as a hybrid", algorithm)
		}
		if IsMLDSATarget(string(algorithm)) {
			t.Errorf("%s is offered as a pure ML-DSA target", algorithm)
		}
	}
	for _, label := range []string{"ML-DSA-65", "ECDSA-P256", "RSA-2048"} {
		if IsHybridAlgorithm(label) {
			t.Errorf("%s is planned as a hybrid", label)
		}
	}
}

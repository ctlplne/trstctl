// SPDX-License-Identifier: BUSL-1.1

package pqc

import "trstctl.com/trstctl/internal/crypto"

// fipsActive is crypto.FIPSEnabled, replaceable in this package's tests.
var fipsActive = crypto.FIPSEnabled

// refuseInFIPS refuses an operation that runs outside the FIPS module while
// the module is active. Callers skip it for the operations that run inside the
// module (ML-KEM-768 and ML-KEM-1024 on a seed-form key; see refuseKEMInFIPS).
// See crypto.ErrPQCNotFIPSValidated.
func refuseInFIPS(algorithm crypto.Algorithm) error {
	if fipsActive() {
		return &fipsRefusal{algorithm: algorithm}
	}
	return nil
}

type fipsRefusal struct{ algorithm crypto.Algorithm }

func (e *fipsRefusal) Error() string {
	return crypto.ErrPQCNotFIPSValidated.Error() + " (" + string(e.algorithm) + ")"
}

func (e *fipsRefusal) Unwrap() error { return crypto.ErrPQCNotFIPSValidated }

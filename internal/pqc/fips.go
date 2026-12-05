// SPDX-License-Identifier: BUSL-1.1

package pqc

import "trstctl.com/trstctl/internal/crypto"

// fipsActive is crypto.FIPSEnabled, replaceable in this package's tests.
var fipsActive = crypto.FIPSEnabled

// refuseInFIPS refuses every operation of this package while the FIPS module
// is active: none of the implementations it links is inside the validated
// module. See crypto.ErrPQCNotFIPSValidated.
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

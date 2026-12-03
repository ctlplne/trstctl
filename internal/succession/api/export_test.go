// SPDX-License-Identifier: BUSL-1.1

package api

// SetMaxKEMDataKeysPerEpochForTest lowers the per-epoch envelope cap and
// returns a restore func.
func SetMaxKEMDataKeysPerEpochForTest(n int) func() {
	old := maxKEMDataKeysPerEpoch
	maxKEMDataKeysPerEpoch = n
	return func() { maxKEMDataKeysPerEpoch = old }
}

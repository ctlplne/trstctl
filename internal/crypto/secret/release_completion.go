// SPDX-License-Identifier: BUSL-1.1

package secret

// completePhysicalRelease always attempts physical release, including after an
// advisory unlock failure. Only that physical result controls ownership: a
// successful unmap/free must never produce an error that causes a stale-address
// wipe/retry. A failed physical release retains the validated original region.
func completePhysicalRelease(unlock, release func() error) error {
	_ = unlock()
	return release()
}

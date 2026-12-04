//go:build !darwin && !linux

// SPDX-License-Identifier: BUSL-1.1

package signing

// lockManagedKeyRoot has no filesystem lock to take on this platform.
func lockManagedKeyRoot(string) (func(), error) { return func() {}, nil }

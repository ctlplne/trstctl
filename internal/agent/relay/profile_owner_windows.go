// SPDX-License-Identifier: BUSL-1.1

package relay

// Windows protects the profile with its access control list, which the
// installation instructions set; there are no mode bits to check.
func requireOwnerOnlyProfile(string, bool) error { return nil }

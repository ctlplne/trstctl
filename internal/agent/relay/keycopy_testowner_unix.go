// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

import "testing"

// AllowProfileOwnerForTest lets a test, which cannot make a file of root, hold
// the permission to copy keys in a file of its own account. It returns how to
// take it back, and it does nothing but stop a program that is not a test.
func AllowProfileOwnerForTest(uid uint32) func() {
	if !testing.Testing() {
		panic("relay: a key copy permission of another account is for tests only")
	}
	before := profileAdministrators
	profileAdministrators = append([]uint32{0}, uid)
	return func() { profileAdministrators = before }
}

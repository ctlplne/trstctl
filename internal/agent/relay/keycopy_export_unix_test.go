// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

// AllowProfileOwnerForTest lets a test, which cannot make a file of root, hold
// the permission in a file of its own account. It returns how to take it back.
func AllowProfileOwnerForTest(uid uint32) func() {
	before := profileAdministrators
	profileAdministrators = append([]uint32{0}, uid)
	return func() { profileAdministrators = before }
}

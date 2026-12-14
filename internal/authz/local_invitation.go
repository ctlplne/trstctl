// SPDX-License-Identifier: BUSL-1.1

package authz

// LocalInvitationRole lists built-in human roles. Automation identities use
// their own enrollment flows. A mutable custom role must not change the
// meaning of an outstanding invitation while the recipient is deciding.
func LocalInvitationRole(role string) bool {
	switch role {
	case "viewer", "auditor", "operator", "ra-officer", "admin":
		return true
	}
	return false
}

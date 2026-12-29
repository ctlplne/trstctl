// SPDX-License-Identifier: BUSL-1.1

package authz

// LocalInvitationRole lists built-in human roles. Automation identities use
// their own enrollment flows. An invitation can also grant one of the tenant's
// own roles; it is then bound to the permissions that role had when it was
// chosen, because an edit must not change an outstanding invitation.
func LocalInvitationRole(role string) bool {
	switch role {
	case "viewer", "auditor", "operator", "ra-officer", "admin", "secrets-developer", "secrets-reader":
		return true
	}
	return false
}

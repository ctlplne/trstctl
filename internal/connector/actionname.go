// SPDX-License-Identifier: BUSL-1.1

package connector

// ValidActionName reports whether name can be the logical name of a host
// profile action that a destination chooses: a short label, never a path, a
// command line or an argument. The empty name means that no action was chosen.
func ValidActionName(name string) bool {
	if len(name) > 64 {
		return false
	}
	for _, r := range name {
		valid := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.'
		if !valid {
			return false
		}
	}
	return true
}

// SPDX-License-Identifier: BUSL-1.1

package licensegate

// AllowedPathsForTest exposes the allowlist to the external test package.
func AllowedPathsForTest() map[string]string { return allowedPaths }

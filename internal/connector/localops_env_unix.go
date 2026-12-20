// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package connector

func localActionEnvironment(_ bool) ([]string, error) {
	return []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}, nil
}

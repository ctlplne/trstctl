// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package secretrender

import "os"

// readPIDFile reads the reload pid file; Windows reloads a service by name, and
// a file's DACL, not its POSIX mode, names who may change it.
func readPIDFile(path string) ([]byte, error) {
	return os.ReadFile(path) // #nosec G304 -- operator-configured pid file (CWE-22)
}

// checkDestinationPath has nothing to add on Windows: the destination's DACL
// is set from its mode (C0420 covers the parent directories).
func checkDestinationPath(string) error { return nil }

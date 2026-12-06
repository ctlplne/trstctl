// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package secretrender

import "os"

// readPIDFile reads the reload pid file; Windows reloads a service by name, and
// a file's DACL, not its POSIX mode, names who may change it.
func readPIDFile(path string) ([]byte, error) {
	return os.ReadFile(path) // #nosec G304 -- operator-configured pid file (CWE-22)
}

// openDestinationDir pins nothing on Windows: the write path there restricts
// and replaces the file by its path, under the DACLs C0420 sets.
func openDestinationDir(string) (*os.Root, error) { return nil, nil }

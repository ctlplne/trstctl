// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package relay

import (
	"os"

	"trstctl.com/trstctl/internal/connector"
)

// Windows keeps who may read a file in its access list, which the delivery
// itself sets. Existence and content are what is compared there.
const compareModes = false

func fileOwner(os.FileInfo) (uid, gid uint32) { return 0, 0 }

func openManagedFile(path string) (*os.File, error) {
	return os.Open(path) // #nosec G304 -- a path this agent installed under its host profile's roots (CWE-22)
}

func restoreAccess(connector.LocalOpsConfig, string, managedFile) error { return nil }

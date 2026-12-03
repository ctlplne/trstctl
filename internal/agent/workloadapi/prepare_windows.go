// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package workloadapi

import (
	"fmt"
	"os"
	"path/filepath"
)

// PrepareSocket removes a stale socket and creates its directory. Windows has
// no unix uid to check; a directory's DACL names who may use it.
func PrepareSocket(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("workloadapi: create socket directory: %w", err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("workloadapi: remove stale socket: %w", err)
	}
	return nil
}

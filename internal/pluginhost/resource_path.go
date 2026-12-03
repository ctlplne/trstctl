// SPDX-License-Identifier: BUSL-1.1

package pluginhost

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// resourceStaysInside refuses a manifest's file resource that, once the
// filesystem is consulted, leaves the operator's prefix (C0443). Allows is
// lexical, and the sandbox opens the effective prefix by name as its root, so a
// symlink under the operator's prefix would otherwise move the module's root
// outside what the operator granted. Network resources and an operator grant
// with no prefix are not checked here.
func resourceStaysInside(operator Grant, c Capability, resource string) error {
	if c != CapFSRead && c != CapFSWrite {
		return nil
	}
	resolved, err := resolveExisting(resource)
	if err != nil {
		return err
	}
	for _, prefix := range operator.PathPrefixes(c) {
		if !pathPrefixAllows(prefix, resource) {
			continue
		}
		root, err := resolveExisting(prefix)
		if err != nil {
			return err
		}
		if pathPrefixAllows(root, resolved) {
			return nil
		}
		return fmt.Errorf("it resolves to %q, outside the host's grant", resolved)
	}
	return nil
}

// resolveExisting resolves symbolic links in the longest existing part of path
// and appends the rest as written.
func resolveExisting(path string) (string, error) {
	path = filepath.Clean(path)
	rest := ""
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			return filepath.Join(resolved, rest), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", err
		}
		rest = filepath.Join(filepath.Base(path), rest)
		path = parent
	}
}

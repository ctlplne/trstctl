// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"fmt"
	"path/filepath"

	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// requireAdministratorOnlyFile checks that only Local System and
// Administrators can change the file or replace it in its folder.
func requireAdministratorOnlyFile(path string) error {
	for _, current := range []string{path, filepath.Dir(path)} {
		safe, err := secretfile.TamperSafeForService(current)
		if err != nil {
			return err
		}
		if !safe {
			return fmt.Errorf("%s may be changed by an account that is not an administrator, or belongs to one; restrict it to SYSTEM and Administrators", current)
		}
	}
	return nil
}

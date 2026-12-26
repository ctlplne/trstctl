// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// requireOwnerOnlyProfile checks that only root, or the account the agent runs
// as, can change a profile that sets variables for the programs it runs. One of
// those variables may be a password, which not everybody on the host may read.
func requireOwnerOnlyProfile(path string, holdsSecret bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("relay: read host profile: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("relay: the owner of the host profile cannot be read")
	}
	if info.Mode().Perm()&0o022 != 0 || stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("relay: the host profile %q sets env for an action, so it must be owned by root and writable by nobody else (owner %d, mode %04o)", path, stat.Uid, info.Mode().Perm())
	}
	if holdsSecret && info.Mode().Perm()&0o004 != 0 {
		return fmt.Errorf("relay: the host profile %q gives an action a password or token in env, so only its owner and group may read it (mode %04o); set mode 0600 or 0640", path, info.Mode().Perm())
	}
	return nil
}

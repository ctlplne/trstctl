// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"trstctl.com/trstctl/internal/connector/native/filepolicy"
)

func (o *localOps) bindReadGroups(groups []filepolicy.ReadGroup) error {
	if len(groups) == 0 {
		return nil
	}
	if err := filepolicy.Validate(groups, o.roots); err != nil {
		return fmt.Errorf("connector: %w", err)
	}
	o.readGroups = make(map[string]filepolicy.ReadGroup, len(groups))
	for i, g := range groups {
		clean, err := o.allowedPath(g.Path)
		if err != nil || clean != g.Path {
			return refusedPath("connector: service_read_groups[%d] needs a resolved file path under an approved root", i)
		}
		info, err := os.Lstat(clean)
		if (err != nil && !errors.Is(err, os.ErrNotExist)) || (err == nil && !info.Mode().IsRegular()) {
			return refusedPath("connector: service_read_groups[%d] destination must be absent or a regular file", i)
		}
		o.readGroups[clean] = g
	}
	return nil
}

// Do not infer permission from the previous inode. A service may still have
// that file loaded while a new configuration check runs as the agent. A file
// that others could read, and that the profile gives to no group, is refused
// rather than replaced by one its service can no longer open.
func (o *localOps) serviceReadGID(family, clean string, previous os.FileInfo) (int, error) {
	if group, ok := o.readGroups[clean]; ok {
		if group.Connector != family {
			return 0, refusedPath("connector: %q is not replaced: service_read_groups reserves it for the %s connector, not %s", clean, group.Connector, family)
		}
		return group.GID, nil
	}
	if runtime.GOOS == "linux" && previous != nil && previous.Mode().Perm()&readableBits(family) != 0 {
		return 0, refusedPath("connector: %q is not replaced: it is readable beyond its owner (mode %04o) and the host profile gives it to no group, so its service could no longer read the new file. Add to service_read_groups in the host profile: {\"connector\": %q, \"path\": %q, \"gid\": %s}, then restart the agent",
			clean, previous.Mode().Perm(), family, clean, suggestedGID(previous))
	}
	return 0, nil
}

// readableBits are the permissions of a present file that a replacement
// without a service_read_groups entry would take away. A files destination
// serves a program trstctl does not know, so both count there.
func readableBits(family string) os.FileMode {
	switch family {
	case "haproxy":
		return 0o040
	case "files":
		return 0o044
	}
	return 0
}

// PreflightServiceFiles repeats the file access decision without staging a
// credential. The actual activation checks the previous inode again.
func PreflightServiceFiles(cfg LocalOpsConfig, family string, paths ...string) error {
	if len(cfg.ServiceReadGroups) == 0 && (readableBits(family) == 0 || runtime.GOOS != "linux") {
		return nil
	}
	raw, err := NewLocalOps(cfg)
	if err != nil {
		return err
	}
	ops := raw.(*localOps)
	for _, path := range paths {
		if path == "" {
			continue
		}
		clean, err := ops.allowedPath(path)
		if err != nil {
			return err
		}
		info, err := os.Lstat(clean)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := ops.serviceReadGID(family, clean, info); err != nil {
			return err
		}
	}
	return nil
}

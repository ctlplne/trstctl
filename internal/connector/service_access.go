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
// that file loaded while a new configuration check runs as the agent.
func (o *localOps) serviceReadGID(family, clean string, previous os.FileInfo) (int, error) {
	if group, ok := o.readGroups[clean]; ok {
		if group.Connector != family {
			return 0, refusedPath("connector: service_read_groups reserves this file for another connector")
		}
		return group.GID, nil
	}
	if runtime.GOOS == "linux" && family == "haproxy" && previous != nil && previous.Mode().Perm()&0o040 != 0 {
		return 0, refusedPath("connector: HAProxy bundle is group-readable. Set service_read_groups in the host profile before replacing it")
	}
	return 0, nil
}

// PreflightServiceFiles repeats the file access decision without staging a
// credential. The actual activation checks the previous inode again.
func PreflightServiceFiles(cfg LocalOpsConfig, family string, paths ...string) error {
	if len(cfg.ServiceReadGroups) == 0 && (family != "haproxy" || runtime.GOOS != "linux") {
		return nil
	}
	raw, err := NewLocalOps(cfg)
	if err != nil {
		return err
	}
	ops := raw.(*localOps)
	for _, path := range paths {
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

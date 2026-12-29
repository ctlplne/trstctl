// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"fmt"
	"log"
	"os"

	"trstctl.com/trstctl/internal/connector/native/fileaccess"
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

// serviceReadGID is the group that the host profile gives this file to, or 0
// when it names none and the file keeps the access it has.
func (o *localOps) serviceReadGID(family, clean string) (int, error) {
	group, ok := o.readGroups[clean]
	if !ok {
		return 0, nil
	}
	if group.Connector != family {
		return 0, refusedPath("connector: %q is not replaced: service_read_groups reserves it for the %s connector, not %s", clean, group.Connector, family)
	}
	return group.GID, nil
}

// stagedAccess is what the staged replacement of clean is given: the profile's
// read group, or else the access of the file that is there now.
func (a *localActivation) stagedAccess(root *os.Root, rel, clean string, data []byte, prior os.FileInfo) (func(*os.File) error, error) {
	gid, err := a.serviceReadGID(a.family, clean)
	if err != nil {
		return nil, err
	}
	if gid != 0 {
		return func(f *os.File) error {
			if err := grantServiceRead(f, gid); err != nil {
				return fmt.Errorf("connector: cannot set service_read_groups on staged file: %w", err)
			}
			return nil
		}, nil
	}
	access, err := accessOf(root, rel, clean, data, prior)
	if err != nil {
		return nil, err
	}
	return access.Apply, ownerRefusal(access.Check())
}

// replacementAccess is stagedAccess for a write outside an activation.
func replacementAccess(root *os.Root, rel, clean string, data []byte) (fileaccess.Access, error) {
	prior, err := root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		prior = nil
	} else if err != nil {
		return fileaccess.Access{}, err
	} else if !prior.Mode().IsRegular() {
		return fileaccess.Access{}, refusedPath("connector: cannot replace non-regular file %q", clean)
	}
	access, err := accessOf(root, rel, clean, data, prior)
	if err != nil {
		return fileaccess.Access{}, err
	}
	return access, ownerRefusal(access.Check())
}

func accessOf(root *os.Root, rel, clean string, data []byte, prior os.FileInfo) (fileaccess.Access, error) {
	var file *os.File
	if prior != nil {
		// A file the agent may not open keeps its owner and permissions all the
		// same; only an access list on it could not be copied, and Check refuses
		// an owner the agent cannot give.
		opened, err := root.OpenFile(rel, os.O_RDONLY|openNonblock, 0)
		if err != nil && !errors.Is(err, os.ErrPermission) {
			return fileaccess.Access{}, err
		}
		if err == nil {
			file = opened
			defer func() { _ = opened.Close() }()
		}
	}
	access, err := fileaccess.For(clean, file, prior, !fileaccess.Public(data))
	if err != nil {
		return fileaccess.Access{}, err
	}
	if said := access.Narrowed(); said != "" {
		log.Printf("trstctl-agent: %s", said)
	}
	return access, nil
}

// ownerRefusal makes an owner that cannot be kept a refusal of the path, so that
// its sentence reaches the delivery report and the console.
func ownerRefusal(err error) error {
	if errors.Is(err, fileaccess.ErrOwner) {
		return refusedPathError{msg: err.Error(), cause: err}
	}
	return err
}

// ServiceFile is a file that a destination replaces. Secret says that the new
// content holds a private key.
type ServiceFile struct {
	Path   string
	Secret bool
}

// PreflightServiceFiles repeats the file access decision without staging a
// file. Every file that the agent could not give its owner is named at once.
func PreflightServiceFiles(cfg LocalOpsConfig, family string, files ...ServiceFile) error {
	raw, err := NewLocalOps(cfg)
	if err != nil {
		return err
	}
	ops := raw.(*localOps)
	var owners []error
	for _, file := range files {
		if file.Path == "" {
			continue
		}
		err := ops.preflightServiceFile(family, file)
		if errors.Is(err, fileaccess.ErrOwner) {
			owners = append(owners, err)
		} else if err != nil {
			return err
		}
	}
	return ownerRefusal(fileaccess.Combine(owners))
}

func (o *localOps) preflightServiceFile(family string, file ServiceFile) error {
	clean, err := o.allowedPath(file.Path)
	if err != nil {
		return err
	}
	gid, err := o.serviceReadGID(family, clean)
	if err != nil || gid != 0 {
		return err
	}
	root, rel, err := o.openConfined(clean)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
		return nil
	}
	if err != nil {
		return err
	}
	access, err := fileaccess.For(clean, nil, info, file.Secret)
	if err != nil {
		return err
	}
	return access.Check()
}

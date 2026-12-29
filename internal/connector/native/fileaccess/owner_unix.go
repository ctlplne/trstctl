// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package fileaccess

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"unicode"
)

// machineGroups carry rights over the whole machine, so the agent never asks to
// join one and never asks for a file to stay with one. A group that owns a
// system folder counts as one too. allow-service holds the same two lists.
var (
	machineGroups = []string{"root", "wheel", "sudo", "admin", "adm", "disk", "docker", "shadow", "kmem", "lxd", "incus", "libvirt", "staff", "sys"}
	systemFolders = []string{"/", "/etc", "/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local", "/boot", "/root", "/var", "/var/lib", "/var/log", "/etc/systemd/system"}
)

func machineGroup(gid int) bool {
	if gid == 0 || slices.Contains(machineGroups, groupName(gid)) {
		return true
	}
	return slices.ContainsFunc(systemFolders, func(folder string) bool {
		info, err := os.Stat(folder)
		if err != nil {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		return ok && int(st.Gid) == gid
	})
}

// ownedFile is a file whose owner or group the agent cannot give a new file.
type ownedFile struct {
	path         string
	uid, gid     int
	mode         os.FileMode
	groupMatters bool
}

// ownerError says what is in the way and what to do. The agent has changed
// nothing when it is returned.
type ownerError struct{ files []ownedFile }

func (e ownerError) Is(target error) bool { return target == ErrOwner }

func (a Access) ownerError() error {
	return ownerError{[]ownedFile{{a.path, a.owner.uid, a.owner.gid, a.mode | a.narrowed, a.groupMatters()}}}
}

// Combine makes one refusal of the owner problems of several files, so that one
// message names them all and one command ends it. Other errors stay as they are.
func Combine(problems []error) error {
	var all ownerError
	var rest []error
	for _, problem := range problems {
		var owned ownerError
		if errors.As(problem, &owned) {
			all.files = append(all.files, owned.files...)
		} else {
			rest = append(rest, problem)
		}
	}
	if len(all.files) > 0 {
		rest = append(rest, all)
	}
	if len(rest) == 1 {
		return rest[0]
	}
	return errors.Join(rest...)
}

// The command comes early: a delivery report keeps only the start of a long
// message.
func (e ownerError) Error() string {
	self := userName(os.Geteuid())
	it, is := "it", "is"
	if len(e.files) > 1 {
		it, is = "them", "are"
	}
	names, states := make([]string, len(e.files)), make([]string, len(e.files))
	for i, f := range e.files {
		names[i] = fmt.Sprintf("%q", f.path)
		subject := "it"
		if len(e.files) > 1 {
			subject = names[i]
		}
		states[i] = fmt.Sprintf("%s belongs to %s:%s (mode %04o)", subject, userName(f.uid), groupName(f.gid), f.mode)
	}
	command, restart := e.handOver(self)
	if restart {
		command += " && sudo systemctl restart trstctl-agent"
	}
	if slices.ContainsFunc(e.files, func(f ownedFile) bool { return strings.ContainsFunc(f.path, unicode.IsControl) }) {
		return fmt.Sprintf("%s %s not replaced, and the agent runs as %s, which may not give a new file that owner and group. The name has control characters: look at its folder and give the file to the agent by hand, or run the agent as root",
			strings.Join(names, " and "), is, self)
	}
	return fmt.Sprintf("%s %s not replaced. Give %s to the agent once, if the service can still read %s then (%s), or run the agent as root (sudo /usr/lib/trstctl-agent/enable-root). Why: %s, and the agent runs as %s, which may not give a new file that owner and group",
		strings.Join(names, " and "), is, it, it, command, strings.Join(states, ", "), self)
}

// handOver is the one command that gives every file the owner and the group
// that its replacement will have. A group that decides who reads the file stays,
// and the agent joins it; a group with rights over the machine never does.
func (e ownerError) handOver(self string) (command string, restart bool) {
	own := os.Getegid()
	member, _ := os.Getgroups()
	var order, join []string
	paths := map[string][]string{}
	for _, f := range e.files {
		gid := own
		if f.groupMatters && !machineGroup(f.gid) {
			gid = f.gid
		}
		group := groupName(gid)
		if gid != own && !slices.Contains(member, gid) && !slices.Contains(join, group) {
			join = append(join, group)
		}
		if paths[group] == nil {
			order = append(order, group)
		}
		paths[group] = append(paths[group], ShellWord(f.path))
	}
	var steps []string
	if len(join) > 0 {
		steps = append(steps, fmt.Sprintf("sudo usermod -a -G %s %s", ShellWord(strings.Join(join, ",")), ShellWord(self)))
	}
	for _, group := range order {
		steps = append(steps, fmt.Sprintf("sudo chown %s %s", ShellWord(self+":"+group), strings.Join(paths[group], " ")))
	}
	return strings.Join(steps, " && "), len(join) > 0
}

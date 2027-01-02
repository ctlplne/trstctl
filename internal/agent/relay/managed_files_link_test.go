// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

import (
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
)

// Whoever owns the folder around an installed file can put something else in its place
// before the agent, which may run as root, sets owner and permissions back. Nothing that
// belongs to another service may get them.
func TestPuttingAccessBackStaysOnTheInstalledFile(t *testing.T) {
	const content = "a key of the web server"
	for name, swap := range map[string]func(t *testing.T, web, payroll string){
		"the folder is a link to another folder": func(t *testing.T, web, payroll string) {
			must(t, os.Rename(web, web+".old"))
			must(t, os.Symlink(payroll, web))
		},
		"a folder further up is a link": func(t *testing.T, web, payroll string) {
			top := filepath.Dir(web)
			must(t, os.Mkdir(filepath.Join(filepath.Dir(payroll), "live"), 0o750))
			must(t, os.Rename(payroll, filepath.Join(filepath.Dir(payroll), "live", "web")))
			must(t, os.Rename(top, top+".old"))
			must(t, os.Symlink("live", top))
		},
		"the file is a link": func(t *testing.T, web, payroll string) {
			must(t, os.Remove(filepath.Join(web, "server.key")))
			must(t, os.Symlink(filepath.Join(payroll, "server.key"), filepath.Join(web, "server.key")))
		},
		"the file is a second name of another file": func(t *testing.T, web, payroll string) {
			must(t, os.Remove(filepath.Join(web, "server.key")))
			must(t, os.Link(filepath.Join(payroll, "server.key"), filepath.Join(web, "server.key")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			must(t, err)
			web, payroll := filepath.Join(root, "apps", "web"), filepath.Join(root, "payroll")
			must(t, os.MkdirAll(web, 0o750))
			must(t, os.Mkdir(payroll, 0o750))
			installed, foreign := filepath.Join(web, "server.key"), filepath.Join(payroll, "server.key")
			must(t, os.WriteFile(installed, []byte(content), 0o600))
			must(t, os.WriteFile(foreign, []byte("the key of payroll"), 0o600))
			before, err := os.Lstat(foreign)
			must(t, err)
			uid, gid := fileOwner(before)
			watch := &ManagedFiles{path: filepath.Join(root, managedFilesStateName), files: map[string]managedFile{installed: {
				Path: installed, TargetID: "target", PrivateKey: true, SHA256: crypto.SHA256Hex([]byte(content)), Mode: 0o644, UID: uid, GID: gid}}}
			swap(t, web, payroll)
			if err := watch.reapplyAccess(connector.LocalOpsConfig{AllowedRoots: []string{root}}, "target", true); err == nil {
				t.Error("replacement path was not refused during access restoration")
			}
			after := os.FileMode(0)
			must(t, filepath.WalkDir(root, func(path string, _ os.DirEntry, walkErr error) error {
				if info, err := os.Lstat(path); err == nil && os.SameFile(info, before) {
					after = info.Mode().Perm()
				}
				return walkErr
			}))
			if after != 0o600 {
				t.Errorf("the key file of another service got the permissions %#o of the web server's file", after)
			}
		})
	}
}

// The installed file itself is still put back.
func TestPuttingAccessBackChangesTheInstalledFile(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	installed := filepath.Join(root, "apps", "server.key")
	must(t, os.Mkdir(filepath.Dir(installed), 0o750))
	must(t, os.WriteFile(installed, []byte("a key"), 0o600))
	info, err := os.Lstat(installed)
	must(t, err)
	uid, gid := fileOwner(info)
	must(t, restoreAccess(connector.LocalOpsConfig{AllowedRoots: []string{root}}, installed, managedFile{Mode: 0o640, UID: uid, GID: gid}))
	info, err = os.Lstat(installed)
	must(t, err)
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("permissions = %#o, want 0640", info.Mode().Perm())
	}
}

// A delivery follows the link to where it leads, so "put back" must not deliver into a
// folder that was swapped for one.
func TestPutBackNamesAFolderThatBecameALink(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	web, payroll := filepath.Join(root, "web"), filepath.Join(root, "payroll")
	must(t, os.Mkdir(web, 0o750))
	must(t, os.Mkdir(payroll, 0o750))
	installed := filepath.Join(web, "server.key")
	watch := &ManagedFiles{files: map[string]managedFile{installed: {Path: installed, TargetID: "target"}}}
	if got := watch.linkedFolder("target"); got != "" {
		t.Fatalf("a plain folder is named as a link: %s", got)
	}
	must(t, os.Remove(web))
	must(t, os.Symlink(payroll, web))
	if got := watch.linkedFolder("target"); got != installed {
		t.Fatalf("linked folder = %q, want %s", got, installed)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

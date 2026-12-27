// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A configuration manager keeps sshd's files as links. The agent must not put a
// file in a link's place: on Linux every link has the mode 0777, and a file with
// that mode lets every account of the host add an SSH authority.
func TestSSHDFileBehindALinkIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links and modes of sshd's files are a Unix matter")
	}
	dir := t.TempDir()
	managed := filepath.Join(dir, "managed_ca_keys")
	const old = "ssh-ed25519 AAAA old\n"
	if err := os.WriteFile(managed, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "trusted_user_ca_keys")
	if err := os.Symlink(managed, link); err != nil {
		t.Fatal(err)
	}
	err := (osFS{}).WriteFileAtomic(link, []byte(old+"ssh-ed25519 AAAA new\n"), 0o644)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") || !strings.Contains(err.Error(), "managed_ca_keys") {
		t.Fatalf("write through a link = %v; want a refusal that names the real file", err)
	}
	info, lerr := os.Lstat(link)
	if lerr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v %v", info, lerr)
	}
	if got, rerr := os.ReadFile(managed); rerr != nil || string(got) != old { // #nosec G304 -- a file that this test made (CWE-22)
		t.Fatalf("the file behind the link = %q %v", got, rerr)
	}
	// The real file keeps its mode.
	if err := os.Chmod(managed, 0o640); err != nil { // #nosec G302 -- the mode that must be kept (CWE-276)
		t.Fatal(err)
	}
	if err := (osFS{}).WriteFileAtomic(managed, []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(managed); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode of the replaced file = %v %v, want 0640", info, err)
	}
}

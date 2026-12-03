// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// C0121: with no signer.socket, the supervised signer's socket lives in a private
// directory the control plane creates, not directly in the shared temp directory
// (whose mode the signer would tighten, and where a local user could squat the name).
func TestChildSignerSocketDefaultsToAPrivateDirectory(t *testing.T) {
	path, cleanup, err := childSignerSocket("")
	if err != nil {
		t.Fatalf("childSignerSocket: %v", err)
	}
	dir := filepath.Dir(path)
	if dir == filepath.Clean(os.TempDir()) {
		t.Fatalf("socket %s is directly in the shared temp directory", path)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("socket directory %s: %v", dir, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("socket directory mode = %o, want 0700", info.Mode().Perm())
	}
	again, againCleanup, err := childSignerSocket("")
	if err != nil {
		t.Fatal(err)
	}
	defer againCleanup()
	if again == path {
		t.Fatal("two control planes were given the same default socket path")
	}
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("cleanup left %s behind: %v", dir, err)
	}

	configured := filepath.Join(t.TempDir(), "signer.sock")
	got, noop, err := childSignerSocket(configured)
	if err != nil || got != configured {
		t.Fatalf("an operator-chosen socket = %q, %v; want it unchanged", got, err)
	}
	noop()
	if _, err := os.Stat(filepath.Dir(configured)); err != nil {
		t.Fatalf("cleanup of an operator-chosen socket removed its directory: %v", err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestPrivateSocketsFitLongTemporaryRoot(t *testing.T) {
	// Unix socket paths are byte-limited, even when a directory name looks short.
	parent := filepath.Join(t.TempDir(), strings.Repeat("界", 36))
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", parent)
	pg, err := bundledPGSocketDirectory()
	if err != nil {
		t.Fatal(err)
	}
	cleanupSocketTestDir(t, pg)
	signer, cleanup, err := childSignerSocket("")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for _, path := range []string{filepath.Join(pg, ".s.PGSQL.65535"), signer} {
		if len(path) > 103 {
			t.Errorf("socket needs %d bytes, exceeding the macOS limit of 103", len(path))
		}
		dir := filepath.Dir(path)
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("expected private socket directory, got %v, %v", info, err)
		}
	}
	for _, name := range []string{"pg_hba.conf", "pg_ident.conf"} {
		info, err := os.Stat(filepath.Join(pg, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected private peer configuration for %s, got %v, %v", name, info, err)
		}
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Errorf("unused temp paths should be removed, entries=%d err=%v", len(entries), err)
	}
}

func TestDefaultSocketsRespectShortTemporaryRoot(t *testing.T) {
	parent, err := os.MkdirTemp("/tmp", "trstctl-test-")
	if err != nil {
		t.Fatal(err)
	}
	cleanupSocketTestDir(t, parent)
	t.Setenv("TMPDIR", parent)
	pg, err := bundledPGSocketDirectory()
	if err != nil {
		t.Fatal(err)
	}
	cleanupSocketTestDir(t, pg)
	signer, cleanup, err := childSignerSocket("")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if filepath.Dir(pg) != parent || filepath.Dir(filepath.Dir(signer)) != parent {
		t.Fatal("short temporary directory was ignored")
	}
}

func cleanupSocketTestDir(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("clean up test socket directory: %v", err)
		}
	})
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// C0466: an event-log backup file is owner-only, including one that existed
// with looser bits.
func TestC0466BackupFileIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	dir := t.TempDir()
	loose := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(loose, []byte("old"), 0o644); err != nil { // #nosec G306 -- the test plants a looser file to prove it is tightened (CWE-276)
		t.Fatal(err)
	}
	for _, path := range []string{loose, filepath.Join(dir, "fresh.jsonl")} {
		f, err := createOwnerOnlyFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 || info.Size() != 0 {
			t.Fatalf("%s: mode %v size %d, want 0600 and truncated", path, info.Mode().Perm(), info.Size())
		}
	}
}

// C0466: an existing full-backup directory with group or world bits is made
// owner-only before any artifact is written into it.
func TestC0466BackupDirIsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	dir := filepath.Join(t.TempDir(), "backup")
	if err := os.Mkdir(dir, 0o755); err != nil { // #nosec G301 -- the test plants a looser directory to prove it is tightened (CWE-276)
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the test loosens the directory to prove it is tightened (CWE-276)
		t.Fatal(err)
	}
	if err := tightenBackupDir(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v, want 0700", info.Mode().Perm())
	}
	file := filepath.Join(dir, "plain")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tightenBackupDir(file); err == nil {
		t.Fatal("a regular file was accepted as the backup directory")
	}
}

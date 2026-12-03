// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestC0466BackupFilesAreOwnerOnly: a file created with the library's 0666 request
// under withPrivateUmask is 0600, and tightenBackupMode lowers an older looser file.
func TestC0466BackupFilesAreOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	created := filepath.Join(dir, "events.jsonl")
	withPrivateUmask(func() {
		f, err := os.Create(created) // #nosec G304 -- test creates a file under t.TempDir (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	})
	if info, err := os.Stat(created); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("created mode = %v err=%v, want 0600", info.Mode().Perm(), err)
	}
	loose := filepath.Join(dir, "old.jsonl")
	if err := os.WriteFile(loose, nil, 0o644); err != nil { // #nosec G306 -- intentionally loose old file proves the tightening (CWE-276)
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil { // #nosec G302 -- intentionally loose old file proves the tightening (CWE-276)
		t.Fatal(err)
	}
	tightenBackupMode(loose, 0o600)
	if info, _ := os.Stat(loose); info.Mode().Perm() != 0o600 {
		t.Fatalf("tightened mode = %v, want 0600", info.Mode().Perm())
	}
}

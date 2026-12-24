// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
)

func TestBackupSetDirectoriesAreNamedByTimeAndFoundByIt(t *testing.T) {
	when := time.Date(2026, 12, 24, 2, 17, 5, 0, time.UTC)
	if got := newBackupSetDir("/backups/", when); got != "/backups/trstctl-20261224-021705Z" {
		t.Fatalf("new set = %q", got)
	}
	if got := newBackupSetDir("/backups/mine", when); got != "/backups/mine" {
		t.Fatalf("a named set was renamed to %q", got)
	}

	parent := t.TempDir() + "/"
	if _, err := newestBackupSetDir(parent); err == nil || !strings.Contains(err.Error(), "holds no complete backup") {
		t.Fatalf("an empty folder: %v", err)
	}
	complete := func(name string, manifest bool) {
		t.Helper()
		dir := filepath.Join(parent, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if manifest {
			if err := os.WriteFile(filepath.Join(dir, backup.FullManifestName), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	complete("trstctl-20261223-021705Z", true)
	complete("trstctl-20261224-021705Z", true)
	complete("trstctl-20261225-021705Z", false) // a backup that failed leaves no manifest
	complete("other-20261226", true)
	got, err := newestBackupSetDir(parent)
	if err != nil || got != filepath.Join(parent, "trstctl-20261224-021705Z") {
		t.Fatalf("newest set = %q, %v", got, err)
	}
	if got, err := newestBackupSetDir("/backups/named"); err != nil || got != "/backups/named" {
		t.Fatalf("a named set = %q, %v", got, err)
	}
}

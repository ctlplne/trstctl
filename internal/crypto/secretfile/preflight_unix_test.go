// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package secretfile_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/secretfile"
)

func TestPreflightRejectsGroupWritableEvaluationRootBeforeCreation(t *testing.T) {
	root := t.TempDir()
	fixture, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixture.Close(); err != nil {
			t.Error(err)
		}
	})
	// Change the same empty fixture directory by handle in both phases.
	if err := fixture.Chmod(".", 0775); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "data", "secrets", "kek.bin")
	err = secretfile.CheckDestination(p)
	if err == nil || !strings.Contains(err.Error(), "unsafe mode 775") {
		t.Fatalf("group writable parent = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "data")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preflight touched the evaluation root: %v", err)
	}
	if err := fixture.Chmod(".", 0700); err != nil {
		t.Fatal(err)
	}
	if err := secretfile.CheckDestination(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "unavailable"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := secretfile.CheckDestination(filepath.Join(root, "link", "key")); err == nil {
		t.Fatal("preflight accepted a dangling parent symlink")
	}
}

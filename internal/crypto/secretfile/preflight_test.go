// SPDX-License-Identifier: BUSL-1.1

package secretfile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/crypto/secretfile"
)

func TestPreflightDoesNotCreateDirectoriesOrReplaceFiles(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "new", "nested", "file")
	if err := secretfile.CheckDestination(missing); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preflight modified the directory: %v", err)
	}
	if err := secretfile.CheckDestination(""); err == nil {
		t.Fatal("empty destination accepted")
	}
	if err := secretfile.CheckDestination(root); err == nil {
		t.Fatal("directory accepted as a file")
	}
	if err := secretfile.Create(missing, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err := secretfile.CheckDestination(missing); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(missing)
	if err != nil || info.Size() != 7 {
		t.Fatal("preflight changed the existing file")
	}
}

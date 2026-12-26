// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"os"
	"path/filepath"
	"testing"
)

// TestN0136ConfinedFileOpsRefuseADirectorySwappedForASymlink pins that file
// operations go through the approved-root handle: when a directory under the
// root is replaced by a symlink to outside after path validation, read, write
// and remove stay inside the root.
func TestN0136ConfinedFileOpsRefuseADirectorySwappedForASymlink(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	raw, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	ops := raw.(*localOps)
	canonicalRoot := ops.roots[0]
	if err := os.WriteFile(filepath.Join(outside, "key.pem"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The path was validated while "sub" was a real directory; it is now a link.
	if err := os.Symlink(outside, filepath.Join(canonicalRoot, "sub")); err != nil {
		t.Fatal(err)
	}
	swapped := filepath.Join(canonicalRoot, "sub", "key.pem")
	if got, err := ops.readConfined(swapped); err == nil {
		t.Fatalf("read followed the swapped directory out of the root: %q", got)
	}
	if err := ops.writeConfined([]FileWrite{{Path: filepath.Join(canonicalRoot, "sub", "new.pem"), Data: []byte("x")}}); err == nil {
		t.Fatal("write followed the swapped directory out of the root")
	}
	if _, err := os.Stat(filepath.Join(outside, "new.pem")); err == nil {
		t.Fatal("write landed outside the approved root")
	}
	if err := ops.removeConfined(swapped, nil); err == nil {
		t.Fatal("remove followed the swapped directory out of the root")
	}
	if _, err := os.Stat(filepath.Join(outside, "key.pem")); err != nil {
		t.Fatalf("file outside the root was touched: %v", err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// C0119: a restore re-hashes each staged artifact through the confined
// verifier. A tree holding a symlink or a FIFO is refused without following
// or opening it, and the restore copy refuses the same entries.
func TestRestoreVerifiesAndCopiesOnlyRegularTreesC0119(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "signer-keystore")
	if err := os.MkdirAll(filepath.Join(tree, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "keys", "k1"), []byte("sealed key"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, n, err := HashTree(tree)
	if err != nil {
		t.Fatal(err)
	}
	artifact := Artifact{Name: "signer-keystore", Path: "signer-keystore", SHA256: sum, Bytes: n, Captured: true}
	if err := VerifyStagedArtifact(context.Background(), dir, artifact); err != nil {
		t.Fatalf("a regular tree did not verify: %v", err)
	}
	if err := CopyRegularTree(tree, filepath.Join(t.TempDir(), "out")); err != nil {
		t.Fatalf("copy a regular tree: %v", err)
	}
	wrong := artifact
	wrong.SHA256 = "0000"
	if err := VerifyStagedArtifact(context.Background(), dir, wrong); err == nil {
		t.Fatal("a mismatched digest verified")
	}
	escape := artifact
	escape.Path = "../signer-keystore"
	if err := VerifyStagedArtifact(context.Background(), dir, escape); err == nil {
		t.Fatal("a path outside the set verified")
	}

	outside := filepath.Join(t.TempDir(), "host-secret")
	if err := os.WriteFile(outside, []byte("not part of the backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(tree, "keys", "link")); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStagedArtifact(context.Background(), dir, artifact); err == nil {
		t.Fatal("a tree holding a symlink verified")
	}
	if err := CopyRegularTree(tree, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("the restore copy followed a symlink")
	}
	if err := os.Remove(filepath.Join(tree, "keys", "link")); err != nil {
		t.Fatal(err)
	}

	if err := syscall.Mkfifo(filepath.Join(tree, "keys", "fifo"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 2)
	go func() { done <- VerifyStagedArtifact(context.Background(), dir, artifact) }()
	go func() { done <- CopyRegularTree(tree, filepath.Join(t.TempDir(), "out")) }()
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("a tree holding a FIFO was accepted")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a FIFO in the tree blocked the restore")
		}
	}
}

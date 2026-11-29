// SPDX-License-Identifier: BUSL-1.1

package backup_test

import (
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/backup"
)

func TestFullBackupStagingPinsVerifiedFileBytes(t *testing.T) {
	source := t.TempDir()
	stage := t.TempDir()
	path := filepath.Join(source, "files", "signer-auth-secret.bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("sealed-original"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := backup.HashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	artifact := backup.Artifact{Path: "files/signer-auth-secret.bin", SHA256: sum, Bytes: size}
	root, err := os.OpenRoot(source)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := backup.StageFullBackupArtifact(t.Context(), root, artifact, stage); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("sealed-replaced"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(stage, "files", "signer-auth-secret.bin")) // #nosec G304 -- test reads its own staged fixture path (CWE-22)
	if err != nil || string(got) != "sealed-original" {
		t.Fatalf("staged artifact = %q, %v", got, err)
	}
}

func TestFullBackupStagingRequiresRegularTreeEntries(t *testing.T) {
	source := t.TempDir()
	stage := t.TempDir()
	path := filepath.Join(source, "files", "signer-keystore")
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "key.bin")
	if err := os.WriteFile(outside, []byte("sealed-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(path, "key.bin")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := backup.StageFullBackupArtifact(t.Context(), root, backup.Artifact{Path: "files/signer-keystore"}, stage); err == nil {
		t.Fatal("nonregular signer tree entry was staged")
	}
}

func TestFullBackupStagingPinsVerifiedTreeBytes(t *testing.T) {
	source := t.TempDir()
	stage := t.TempDir()
	path := filepath.Join(source, "files", "signer-keystore")
	if err := os.MkdirAll(filepath.Join(path, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(path, "nested", "key.bin")
	if err := os.WriteFile(entry, []byte("sealed-original"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := backup.HashTree(path)
	if err != nil {
		t.Fatal(err)
	}
	artifact := backup.Artifact{Path: "files/signer-keystore", SHA256: sum, Bytes: size}
	root, err := os.OpenRoot(source)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := backup.StageFullBackupArtifact(t.Context(), root, artifact, stage); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, []byte("sealed-replaced"), 0o600); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(stage, "files", "signer-keystore")
	got, n, err := backup.HashTree(staged)
	if err != nil || got != sum || n != size {
		t.Fatalf("staged tree digest = %q/%d, %v; want %q/%d", got, n, err, sum, size)
	}
}

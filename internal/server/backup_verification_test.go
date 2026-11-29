// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

func TestConfiguredBackupVerificationRequiresMatchingDeploymentKey(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Secrets.KEKFile = filepath.Join(dir, "deployment-kek")
	if err := secretfile.Create(cfg.Secrets.KEKFile, bytes.Repeat([]byte{0x41}, 32)); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(dir, "full-backup")
	if err := os.Mkdir(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(backupDir, "events.bin")
	if err := os.WriteFile(artifactPath, []byte("event data"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := backup.HashFile(artifactPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest := backup.NewFullManifest([]backup.Artifact{{
		Name: "event-log", Role: "event-log", Path: "events.bin", SHA256: sum,
		Bytes: size, Exists: true, Captured: true, Required: true,
	}})
	key, err := backupIntegrityKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.WriteAuthenticatedFullManifest(filepath.Join(backupDir, backup.FullManifestName), manifest, key); err != nil {
		t.Fatal(err)
	}
	secret.Wipe(key)
	verify := func() (backup.VerifyReport, error) { return verifyConfiguredFullBackup(cfg, backupDir) }
	if got := upgradeBackupState(backupDir, time.Now(), verify); !got.Verified || !got.Fresh {
		t.Fatalf("matching deployment key did not verify recent backup: %+v", got)
	}
	other := config.Default()
	other.Secrets.KEKFile = filepath.Join(dir, "different-kek")
	if err := secretfile.Create(other.Secrets.KEKFile, bytes.Repeat([]byte{0x42}, 32)); err != nil {
		t.Fatal(err)
	}
	if got := upgradeBackupState(backupDir, time.Now(), func() (backup.VerifyReport, error) {
		return verifyConfiguredFullBackup(other, backupDir)
	}); got.Verified || got.Fresh {
		t.Fatalf("different deployment key verified backup: %+v", got)
	}
	if got := upgradeBackupState(backupDir, time.Now(), nil); got.Verified || got.Fresh {
		t.Fatalf("missing verifier reported a recoverable backup: %+v", got)
	}
}

func TestFullRestorePreflightsContainedArtifactSet(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Secrets.KEKFile = filepath.Join(dir, "deployment-kek")
	if err := secretfile.Create(cfg.Secrets.KEKFile, bytes.Repeat([]byte{0x45}, 32)); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(dir, "full-backup")
	if err := os.Mkdir(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(backupDir, "events.bin")
	if err := os.WriteFile(regular, []byte("event data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(regular, filepath.Join(backupDir, "linked-events.bin")); err != nil {
		t.Fatal(err)
	}
	sum, size, err := backup.HashFile(regular)
	if err != nil {
		t.Fatal(err)
	}
	manifest := backup.NewFullManifest([]backup.Artifact{{
		Name: "event-log", Role: "event-log", Path: "linked-events.bin", SHA256: sum,
		Bytes: size, Exists: true, Captured: true, Required: true,
	}})
	key, err := backupIntegrityKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.WriteAuthenticatedFullManifest(filepath.Join(backupDir, backup.FullManifestName), manifest, key); err != nil {
		t.Fatal(err)
	}
	secret.Wipe(key)
	if _, err := RunFullRestore(t.Context(), cfg, backupDir); err == nil || !strings.Contains(err.Error(), "artifact set did not verify") {
		t.Fatalf("full restore skipped artifact containment preflight: %v", err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
)

// "Encrypted with your backup key" has to be true for the whole set: the event history and the
// database rows went into it in clear, and the pages say to copy it to another machine.
func TestFullBackupWithAKeyHoldsNothingReadable(t *testing.T) {
	info := eventProtectionPostgresBackupFixture(t, time.Hour, false)
	cfg := *info.Config
	cfg.Backup.AllowUnencrypted = false
	cfg.Backup.EncryptionKeyFile = filepath.Join(t.TempDir(), "backup.key")
	if err := os.WriteFile(cfg.Backup.EncryptionKeyFile, bytes.Repeat([]byte{9}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "set")
	manifest, err := RunFullBackup(t.Context(), &cfg, dir)
	if err != nil {
		t.Fatal(err)
	}

	// What the fixture put into the event history and into an independent table.
	secrets := []string{"protected-sql-subject@example.invalid", "Protected SQL backup", "Legacy SQL neighbor", info.Tenant}
	var streams int
	if err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || entry.Name() == backup.FullManifestName {
			return err
		}
		raw, err := os.ReadFile(path) // #nosec G304 G122 -- the test's own backup set in its temporary folder (CWE-22)
		if err != nil {
			return err
		}
		if strings.HasPrefix(entry.Name(), "events.jsonl") || strings.HasPrefix(entry.Name(), "postgres-state.jsonl") {
			streams++
		}
		for _, text := range secrets {
			if bytes.Contains(raw, []byte(text)) || bytes.Contains(raw, []byte(hex.EncodeToString([]byte(text)))) {
				t.Errorf("%s holds %q in clear", entry.Name(), text)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if streams != 2 {
		t.Errorf("the set holds %d of the two large files", streams)
	}
	for _, name := range []string{eventLogArtifact, postgresStateArtifact} {
		if a, ok := manifestArtifact(manifest, name); !ok || !a.Sensitive || a.Encryption == nil || a.PlaintextSHA256 == "" || a.PlaintextBytes == 0 {
			t.Errorf("the manifest does not say that %s is encrypted: %+v", name, a)
		}
	}

	target := protectedSQLRestoreTarget(t, &cfg)
	withoutKey := *target
	withoutKey.Backup.EncryptionKeyFile = ""
	if _, err := RunFullRestore(t.Context(), &withoutKey, dir); err == nil || !strings.Contains(err.Error(), "TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE") {
		t.Fatalf("a restore without the key = %v, want the setting that is missing", err)
	}
	damaged := filepath.Join(t.TempDir(), "damaged")
	if err := os.CopyFS(damaged, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	stream := filepath.Join(damaged, "postgres-state.jsonl.enc")
	raw, err := os.ReadFile(stream) // #nosec G304 -- the test's own backup set (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stream, raw[:len(raw)-1], 0o600); err != nil { // #nosec G703 -- the test damages its own backup set in its temporary folder (CWE-22)
		t.Fatal(err)
	}
	if _, err := RunFullRestore(t.Context(), target, damaged); err == nil {
		t.Fatal("a restore accepted a damaged set")
	}
	summary, err := RunFullRestore(t.Context(), target, dir)
	if err != nil {
		t.Fatalf("restore with the key: %v", err)
	}
	if summary.Records == 0 {
		t.Error("the restore brought back no database rows")
	}
}

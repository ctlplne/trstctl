// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/signing"
)

// splitLayout builds the plain-host layout: replicas keep a key directory of
// their own, and the signer keeps another.
func splitLayout(t *testing.T) (*config.Config, *fullBackupEncryption) {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) string {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("signer/keys/issuing-ca.key", "sealed ca key")
	write("signer/keys/audit-export.key", "sealed audit key")
	write("replica/keys/agid-control-plane/reachability-verdict-v1.sealed", "sealed verdict key")
	write("replica/keys/agid-control-plane/reachability-verdict-v1.pub", "public verdict key")
	cfg := &config.Config{}
	cfg.Signer.KeyStoreDir = filepath.Join(root, "replica/keys")
	cfg.Backup.SignerKeyStoreDir = filepath.Join(root, "signer/keys")
	cfg.Signer.AuthSecretFile = write("replica/sign-auth.bin", "authorization")
	cfg.CA.CertFile = write("replica/issuing-ca.crt", "certificate")
	cfg.Secrets.KEKFile = write("replica/kek.bin", "kek")
	key := bytes.Repeat([]byte{7}, 32)
	keyID, err := backup.BackupArtifactKeyID(key)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, &fullBackupEncryption{key: key, keyID: keyID}
}

func TestFullBackupCarriesTheControlPlaneKeysOfASplitLayout(t *testing.T) {
	cfg, enc := splitLayout(t)
	dir := filepath.Join(t.TempDir(), "backup")
	artifacts, err := captureFullBackupFiles(cfg, dir, enc)
	if err != nil {
		t.Fatal(err)
	}
	manifest := backup.NewFullManifest(artifacts)
	keys, ok := manifestArtifact(manifest, controlPlaneKeysArtifact)
	if !ok || !keys.Captured || !keys.Required || keys.Encryption == nil {
		t.Fatalf("control plane keys are missing or open in the backup: %+v", keys)
	}
	store, _ := manifestArtifact(manifest, "signer-keystore")
	if store.SourcePath != cfg.Backup.SignerKeyStoreDir {
		t.Fatalf("signer key store source = %q, want the signer's own directory %q", store.SourcePath, cfg.Backup.SignerKeyStoreDir)
	}

	target := &config.Config{}
	root := t.TempDir()
	target.Signer.KeyStoreDir = filepath.Join(root, "replica/keys")
	target.Backup.SignerKeyStoreDir = filepath.Join(root, "signer/keys")
	target.Signer.AuthSecretFile = filepath.Join(root, "replica/sign-auth.bin")
	target.CA.CertFile = filepath.Join(root, "replica/issuing-ca.crt")
	if err := restoreFullBackupFileArtifacts(manifest, dir, target, enc.key); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(target.Signer.KeyStoreDir, agidReachabilityKeyFile)
	if got, err := os.ReadFile(sealed); err != nil || string(got) != "sealed verdict key" { // #nosec G304 -- the test's own folder (CWE-22)
		t.Fatalf("restored sealed verdict key = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(target.Backup.SignerKeyStoreDir, "issuing-ca.key")); err != nil {
		t.Fatalf("signer key store was not restored where the signer keeps it: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target.Signer.KeyStoreDir, "issuing-ca.key")); err == nil {
		t.Fatal("the signer's keys were written into the replicas' key directory")
	}
}

func TestFullBackupOfOneKeyDirectoryAddsNoSeparateControlPlaneKeys(t *testing.T) {
	cfg, enc := splitLayout(t)
	cfg.Backup.SignerKeyStoreDir = ""
	cfg.Signer.KeyStoreDir = filepath.Join(filepath.Dir(cfg.Signer.KeyStoreDir), "..", "signer", "keys")
	artifacts, err := captureFullBackupFiles(cfg, filepath.Join(t.TempDir(), "backup"), enc)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := manifestArtifact(backup.NewFullManifest(artifacts), controlPlaneKeysArtifact); ok {
		t.Fatal("a signer store that holds the verdict key itself must not be captured twice")
	}
}

func TestFullBackupSaysWhatToSetWhenItDoesNotSeeTheSignerStore(t *testing.T) {
	cfg, _ := splitLayout(t)
	cfg.Backup.SignerKeyStoreDir = ""
	err := requireFullBackupSignerCustody(signerCustodyDir(cfg), issuingCAHandle)
	if err == nil {
		t.Fatal("a directory without the signer's keys was accepted as custody")
	}
	for _, want := range []string{"TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR", "--keystore", "read access"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("custody error %q does not mention %q", err, want)
		}
	}
}

func TestFullBackupWithoutTheControlPlaneKeysSaysSo(t *testing.T) {
	cfg, enc := splitLayout(t)
	if err := os.RemoveAll(filepath.Join(cfg.Signer.KeyStoreDir, "agid-control-plane")); err != nil {
		t.Fatal(err)
	}
	_, err := captureFullBackupFiles(cfg, filepath.Join(t.TempDir(), "backup"), enc)
	if err == nil || !strings.Contains(err.Error(), "start a replica once") {
		t.Fatalf("a backup without the control plane keys did not say what to do: %v", err)
	}
}

func TestVerifyingABackupNoticesMissingControlPlaneKeys(t *testing.T) {
	cfg, enc := splitLayout(t)
	artifacts, err := captureFullBackupFiles(cfg, filepath.Join(t.TempDir(), "backup"), enc)
	if err != nil {
		t.Fatal(err)
	}
	manifest := backup.NewFullManifest(artifacts)
	report := backup.VerifyReport{Verified: true}
	noteMissingControlPlaneKeys(cfg, manifest, &report)
	if !report.Verified {
		t.Fatalf("a complete backup was reported incomplete: %+v", report.Checks)
	}
	var older []backup.Artifact
	for _, a := range manifest.Artifacts {
		if a.Name != controlPlaneKeysArtifact {
			older = append(older, a)
		}
	}
	noteMissingControlPlaneKeys(cfg, backup.NewFullManifest(older), &report)
	if report.Verified || len(report.Checks) != 1 || report.Checks[0].Name != controlPlaneKeysArtifact || !report.Checks[0].Required {
		t.Fatalf("a backup without the control plane keys passed verification: %+v", report)
	}
}

func TestRestoreLeavesFilesThatAlreadyMatchTheBackup(t *testing.T) {
	cfg, enc := splitLayout(t)
	artifacts, err := captureFullBackupFiles(cfg, filepath.Join(t.TempDir(), "backup"), enc)
	if err != nil {
		t.Fatal(err)
	}
	manifest := backup.NewFullManifest(artifacts)
	files := restoreFileTargets(manifest, cfg)
	if write, there := restoreFilesToWrite(manifest, files); len(write) != 0 || len(there) != len(files) {
		t.Fatalf("files identical to the backup must be left alone: write %v, in place %v", write, there)
	}
	if err := os.WriteFile(filepath.Join(cfg.Backup.SignerKeyStoreDir, "issuing-ca.key"), []byte("another key"), 0o600); err != nil {
		t.Fatal(err)
	}
	write, _ := restoreFilesToWrite(manifest, files)
	if len(write) != 1 || write[0].name != "signer-keystore" {
		t.Fatalf("a changed key store must be written again, got %v", write)
	}
}

func TestRestoreNeedsSignerListsTheNextSteps(t *testing.T) {
	err := &RestoreNeedsSignerError{
		Signer: "/run/signer.sock", Written: []string{"signer-keystore (/srv/signer/keys)"},
		AlreadyThere: []string{"ca-certificate (/srv/ca.crt)"}, Facts: []string{"CA certificate \"x\""},
		KeyStoreDir: "/srv/signer/keys", AuthFile: "/srv/sign-auth.bin",
	}
	for _, want := range []string{"step 1 of 2", "/run/signer.sock", "signer-keystore (/srv/signer/keys)", "left alone", "Checked without the signer", "Start the signer", "same command again", "start one replica"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("message %q lacks %q", err, want)
		}
	}
}

func TestRestoreRefusesToChangeTheKeyStoreOfARunningSigner(t *testing.T) {
	old := restoreSignerProbe
	restoreSignerProbe = 200 * time.Millisecond
	defer func() { restoreSignerProbe = old }()

	cfg, _ := splitLayout(t)
	cfg.Signer.Mode = config.SignerExternal
	socketDir, err := os.MkdirTemp("", "ts-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(socketDir) }()
	cfg.Signer.Socket = filepath.Join(socketDir, "s.sock")
	write := []restoreFile{{name: "signer-keystore", dst: cfg.Backup.SignerKeyStoreDir, tree: true}}
	if err := refuseRestoreOverRunningSigner(context.Background(), cfg, write); err != nil {
		t.Fatalf("a stopped signer must not block the restore: %v", err)
	}

	kekW, err := kek.LoadOrCreate(filepath.Join(socketDir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	authz, err := crypto.NewSignAuthorizer(bytes.Repeat([]byte{0x5A}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer authz.Destroy()
	srv, err := signing.NewPersistentServer(signing.NewKeyStore(filepath.Join(socketDir, "keys"), kekW), signing.WithAuthorizer(authz))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = signing.ServeServerWithOptions(ctx, cfg.Signer.Socket, srv, signing.ServeOptions{AllowInsecureDevNonLinux: runtime.GOOS != "linux"})
	}()
	defer func() { cancel(); <-done }()
	restoreSignerProbe = 10 * time.Second
	err = refuseRestoreOverRunningSigner(context.Background(), cfg, write)
	if err == nil || !strings.Contains(err.Error(), "stop the signer first") {
		t.Fatalf("a restore over a running signer's key store was not refused: %v", err)
	}
	if err := refuseRestoreOverRunningSigner(context.Background(), cfg, nil); err != nil {
		t.Fatalf("nothing to write must never be refused: %v", err)
	}
}

// The scheduled restore drill restores into a throwaway root. It must never
// take the key store of the signer that is running for the real deployment.
func TestRestoreDrillNeverTargetsTheRunningSignersKeyStore(t *testing.T) {
	cfg, _ := splitLayout(t)
	root := t.TempDir()
	drill, err := isolatedRestoreConfig(cfg, "postgres://drill", root)
	if err != nil {
		t.Fatal(err)
	}
	if got := signerCustodyDir(&drill); !strings.HasPrefix(got, root) {
		t.Fatalf("the drill restores the signer's key store into %q, outside its own root %q", got, root)
	}
	if _, split := controlPlaneKeysDir(&drill); split {
		t.Fatal("the drill kept a separate control plane key directory")
	}
}

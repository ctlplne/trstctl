// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/stacksettings"
)

func TestStackCommandRefusesWhatItCannotUse(t *testing.T) {
	getenv := func(string) string { return "" }
	for name, args := range map[string][]string{
		"no verb":         {},
		"unknown verb":    {"copy"},
		"no signer KEK":   {"backup"},
		"two names":       {"backup", "--signer-kek-file=/k", "one", "two"},
		"a path as name":  {"restore", "--signer-kek-file=/k", "../escape"},
		"a hidden folder": {"restore", "--signer-kek-file=/k", ".hidden"},
		"no backup yet":   {"preflight", "--signer-kek-file=/k", "--backups=" + t.TempDir()},
	} {
		err := runStack(context.Background(), args, getenv, strings.NewReader(strings.Repeat("k", 32)), &bytes.Buffer{}, &bytes.Buffer{})
		if err == nil {
			t.Fatalf("%s: the command ran", name)
		}
	}
}

func TestStackKeyFromStandardInput(t *testing.T) {
	if _, _, err := stackKeyFromStdin(strings.NewReader(""), true); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty key = %v, want it named", err)
	}
	if _, _, err := stackKeyFromStdin(strings.NewReader("short"), true); err == nil || !strings.Contains(err.Error(), "openssl rand") {
		t.Fatalf("short key for a new backup = %v, want how to make one", err)
	}
	path, cleanup, err := stackKeyFromStdin(strings.NewReader("short"), false)
	if err != nil {
		t.Fatalf("a restore reads the key that made the backup, however short: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the private copy of the key = %v, %v", info, err)
	}
	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the private copy of the key outlived the command: %v", err)
	}
}

// A restore puts a key where its service reads it, and never replaces a key that a used stack holds.
func TestStackKeysAreNotReplacedInAUsedProject(t *testing.T) {
	dir := t.TempDir()
	used := stackKeyFile{role: "deployment-kek", path: filepath.Join(dir, "secrets", "kek.bin"), required: true}
	if err := placeStackKey(used, []byte("from the backup")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(used.path); string(got) != "from the backup" { // #nosec G304 -- test-only path under t.TempDir
		t.Fatalf("key not put in place: %q", got)
	}
	if info, _ := os.Stat(used.path); info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v, want owner only", info.Mode().Perm())
	}
	if err := placeStackKey(used, []byte("from the backup")); err != nil {
		t.Fatalf("running the restore again over its own result: %v", err)
	}
	err := placeStackKey(used, []byte("another key"))
	if err == nil || !strings.Contains(err.Error(), "docker compose down --volumes") {
		t.Fatalf("a different key over a used project = %v, want the empty-project instruction", err)
	}
	if got, _ := os.ReadFile(used.path); string(got) != "from the backup" { // #nosec G304 -- test-only path under t.TempDir
		t.Fatal("a refused restore replaced the key")
	}
	fresh := stackKeyFile{role: "event-auth-key", path: filepath.Join(dir, "natsauth", "event-auth.key"), replaceable: true}
	if err := os.MkdirAll(filepath.Dir(fresh.path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fresh.path, []byte("made by the new stack"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := placeStackKey(fresh, []byte("from the backup")); err != nil {
		t.Fatalf("a key that the new stack made for itself and nothing used: %v", err)
	}
	if got, _ := os.ReadFile(fresh.path); string(got) != "from the backup" { // #nosec G304 -- test-only path under t.TempDir
		t.Fatalf("event key = %q, want the backup's", got)
	}
}

func TestNewestStackBackupSkipsIncompleteFolders(t *testing.T) {
	root := t.TempDir()
	make := func(name string, complete bool, age time.Duration) {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Join(dir, stackKeysDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if !complete {
			return
		}
		manifest := filepath.Join(dir, backup.FullManifestName)
		if err := os.WriteFile(manifest, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(-age)
		if err := os.Chtimes(manifest, when, when); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := newestStackBackup(root); err == nil || !strings.Contains(err.Error(), "no complete stack backup") {
		t.Fatalf("empty folder = %v", err)
	}
	make("stack-old", true, 48*time.Hour)
	make("stack-new", true, time.Hour)
	make("stack-halfway", false, 0)
	got, err := newestStackBackup(root)
	if err != nil || got != "stack-new" {
		t.Fatalf("newest = %q, %v, want the newest complete one", got, err)
	}
}

// The check before an upgrade tries to restore the newest backup with the key on standard input,
// so it stops at the database and not at a missing backup or key.
func TestStackPreflightChecksTheNewestBackup(t *testing.T) {
	root := t.TempDir()
	for i, name := range []string{"stack-old", "stack-new"} {
		if err := os.MkdirAll(filepath.Join(root, name, stackKeysDir), 0o700); err != nil {
			t.Fatal(err)
		}
		manifest := filepath.Join(root, name, backup.FullManifestName)
		if err := os.WriteFile(manifest, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(time.Duration(i-2) * time.Hour)
		if err := os.Chtimes(manifest, when, when); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{
		"TRSTCTL_POSTGRES_MODE": "external", "TRSTCTL_POSTGRES_DSN": "postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=2",
		"TRSTCTL_NATS_MODE": "external", "TRSTCTL_NATS_URL": "nats://127.0.0.1:1", "TRSTCTL_NATS_ALLOW_PLAINTEXT_DEV": "true",
		"TRSTCTL_NATS_ALLOW_SINGLE_REPLICA": "true", "TRSTCTL_POSTGRES_ALLOW_PLAINTEXT": "true", "TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER": "true",
	}
	var out bytes.Buffer
	err := runStack(t.Context(), []string{"preflight", "--signer-kek-file=/k", "--backups=" + root},
		func(k string) string { return env[k] }, strings.NewReader(strings.Repeat("k", 32)), &out, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("preflight = %v, want it to reach for the database", err)
	}
	if !strings.Contains(out.String(), "the backup stack-new.") {
		t.Fatalf("preflight says %q, want the newest backup named", out.String())
	}
	got := stackEnv(func(k string) string { return "from the stack: " + k }, "TRSTCTL_BACKUP_DIRECTORY", "/backups/stack-new")
	if got("TRSTCTL_BACKUP_DIRECTORY") != "/backups/stack-new" || got("OTHER") != "from the stack: OTHER" {
		t.Fatal("the command's own setting does not win, or it hides another one")
	}
}

// The stack's keys come out of a backup only under the key that made it, each one bound to its own name.
func TestInstallStackKeysOpensOnlyWithTheBackupKey(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.Secrets.KEKFile = filepath.Join(dir, "target", "secrets", "kek.bin")
	cfg.NATS.EventAuthKeyFile = filepath.Join(dir, "target", "natsauth", "event-auth.key")
	cfg.Auth.SessionSecretFile = filepath.Join(dir, "target", "auth", "session.secret")
	opts := stackOptions{signerKEK: filepath.Join(dir, "target", "signer-kek", "kek.bin")}
	key := bytes.Repeat([]byte{7}, 32)
	files := map[string]string{"deployment-kek": "deployment key", "signer-kek": "signer key", "event-auth-key": "event key", "session-secret": "session key"}
	set := filepath.Join(dir, "backup")
	for role, content := range files {
		src := filepath.Join(dir, "source-"+role)
		if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(set, stackKeysDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := backup.WriteEncryptedFile(src, filepath.Join(set, stackKeysDir, role), key, stackKeyAAD(role), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := bytes.Repeat([]byte{9}, 32)
	if err := installStackKeys(cfg, opts, set, other, io.Discard); err == nil || !strings.Contains(err.Error(), "is this the key that made it") {
		t.Fatalf("another key = %v, want it said", err)
	}
	if _, err := os.Stat(cfg.Secrets.KEKFile); !os.IsNotExist(err) {
		t.Fatalf("a wrong key left a file behind: %v", err)
	}
	if err := installStackKeys(cfg, opts, set, key, io.Discard); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{cfg.Secrets.KEKFile: "deployment key", opts.signerKEK: "signer key",
		cfg.NATS.EventAuthKeyFile: "event key", cfg.Auth.SessionSecretFile: "session key"} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want { // #nosec G304 -- test-only path under t.TempDir
			t.Fatalf("%s = %q, %v, want %q", path, got, err, want)
		}
	}
	// One key moved into another's slot fails to open: each is bound to its own name.
	swap := filepath.Join(dir, "swapped")
	if err := os.MkdirAll(filepath.Join(swap, stackKeysDir), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"deployment-kek", "signer-kek", "event-auth-key"} {
		from := "signer-kek"
		if role == "signer-kek" {
			from = "deployment-kek"
		}
		raw, err := os.ReadFile(filepath.Join(set, stackKeysDir, from)) // #nosec G304 -- test-only path under t.TempDir
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(swap, stackKeysDir, role), raw, 0o600); err != nil { // #nosec G703 -- test-only path under t.TempDir (CWE-22)
			t.Fatal(err)
		}
	}
	cfg.Secrets.KEKFile = filepath.Join(dir, "second", "kek.bin")
	if err := installStackKeys(cfg, opts, swap, key, io.Discard); err == nil {
		t.Fatal("a key in another key's slot was accepted")
	}
}

// A backup carries what the stack had switched on, and the restore says so before the first start,
// because the compose files that switched it on are not in the backup.
func TestStackSettingsTravelWithTheBackup(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.CA.CertFile = filepath.Join(root, "data", "ca", "issuing-ca.crt")
	cfg.AgentChannel.Enabled = true
	cfg.AgentChannel.ClaimableJobKinds = []string{"endpoint.renew"}
	cfg.CA.PublicationBaseURL = "http://127.0.0.1:63103"
	if err := stacksettings.Write(filepath.Join(root, "data", "ca", stacksettings.FileName), stacksettings.Capture(cfg)); err != nil {
		t.Fatal(err)
	}
	set := filepath.Join(root, "backups", "stack-1")
	if err := os.MkdirAll(set, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveStackSettings(cfg, set); err != nil {
		t.Fatal(err)
	}

	fresh := &config.Config{}
	fresh.CA.CertFile = filepath.Join(root, "new", "ca", "issuing-ca.crt")
	var out bytes.Buffer
	if err := restoreStackSettings(fresh, set, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"endpoint.renew", "http://127.0.0.1:63103", "docker compose -f compose.yaml -f"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the restore does not say %q:\n%s", want, out.String())
		}
	}
	if _, ok, err := stacksettings.Read(filepath.Join(root, "new", "ca", stacksettings.RestoredFileName)); err != nil || !ok {
		t.Fatalf("the restore left no record for the first start: %v %v", ok, err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

func TestAdminKeyBackupVerifiesRecoveryWithoutOpeningTheDatabase(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "active-kek")
	kit := filepath.Join(dir, "backup.jwe")
	recovered := filepath.Join(dir, "recovered")
	passFile := filepath.Join(dir, "kit-passphrase")
	pass := []byte("local test recovery phrase only")
	if err := secretfile.Create(passFile, pass); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.NewKEK()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(key)
	getenv := func(name string) string {
		if name == "TRSTCTL_SECRETS_KEK_FILE" {
			return source
		}
		return ""
	}
	command := func(action string, extra ...string) error {
		t.Helper()
		args := []string{"admin", "key-backup", action, "--kit", kit, "--passphrase-file", passFile}
		var output bytes.Buffer
		err := run(t.Context(), append(args, extra...), getenv, &output, &output)
		if err == nil && action == "verify" {
			wrapped, readErr := secretfile.LoadBounded(kit, 4096)
			defer secret.Wipe(wrapped)
			if readErr != nil || !bytes.Contains(output.Bytes(), []byte(crypto.SHA256Hex(wrapped))) {
				t.Fatal("verify did not identify the encrypted bytes to compare after copying off-host")
			}
		}
		if bytes.Contains(output.Bytes(), pass) || bytes.Contains(output.Bytes(), key) || bytes.Contains(output.Bytes(), []byte(base64.StdEncoding.EncodeToString(key))) {
			t.Fatal("command printed secret material")
		}
		return err
	}
	if err := command("create"); err == nil {
		t.Fatal("created a kit for an installation with no key")
	}
	if _, err := os.Lstat(source); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a backup command generated a deployment key")
	}
	if err := secretfile.Create(source, key); err != nil {
		t.Fatal(err)
	}
	if err := command("create"); err != nil {
		t.Fatalf("create kit: %v", err)
	}
	if err := command("create"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second create must preserve the first kit: %v", err)
	}
	if err := command("verify"); err != nil {
		t.Fatal(err)
	}
	if err := command("restore", "--out", source); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing deployment key must be preserved: %v", err)
	}
	if err := command("restore", "--out", recovered); err != nil {
		t.Fatal(err)
	}
	got, err := secretfile.LoadBounded(recovered, 32)
	defer secret.Wipe(got)
	if err != nil || !crypto.ConstantTimeEqual(key, got) {
		t.Fatal("restored owner-only file differs from original key")
	}
	source = filepath.Join(dir, "other-installation")
	other, err := crypto.NewKEK()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(other)
	if err := secretfile.Create(source, other); err != nil {
		t.Fatal(err)
	}
	if err := command("verify"); err == nil {
		t.Fatal("verified kit from a different installation")
	}
	passFile = filepath.Join(dir, "wrong-passphrase")
	if err := secretfile.Create(passFile, []byte("a different test recovery phrase")); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "never-written")
	if err := command("restore", "--out", missing); err == nil {
		t.Fatal("restore succeeded with wrong passphrase")
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed decryption touched the destination")
	}
}

// In a container the operator's passphrase file belongs to another user, and a pipeline has
// no terminal. Both can hand the passphrase over on standard input.
func TestAdminKeyBackupReadsThePassphraseFromStandardInput(t *testing.T) {
	dir := t.TempDir()
	source, kit := filepath.Join(dir, "active-kek"), filepath.Join(dir, "backup.jwe")
	key, err := crypto.NewKEK()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(key)
	if err := secretfile.Create(source, key); err != nil {
		t.Fatal(err)
	}
	getenv := func(name string) string {
		if name == "TRSTCTL_SECRETS_KEK_FILE" {
			return source
		}
		return ""
	}
	command := func(input, action string, args ...string) error {
		t.Helper()
		path := filepath.Join(dir, "standard-input")
		if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
			t.Fatal(err)
		}
		in, err := os.Open(path) // #nosec G304 -- a file of this test (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = in.Close() }()
		terminal := os.Stdin
		os.Stdin = in
		defer func() { os.Stdin = terminal }()
		var output bytes.Buffer
		err = run(t.Context(), append([]string{"admin", "key-backup", action, "--kit", kit}, args...), getenv, &output, &output)
		if pass := strings.TrimSpace(input); pass != "" && bytes.Contains(output.Bytes(), []byte(pass)) {
			t.Fatal("command printed the passphrase")
		}
		return err
	}
	const pass = "local test recovery phrase only" // #nosec G101 -- synthetic passphrase of this test (CWE-798)
	for name, input := range map[string]string{"empty": "", "short": "short\n", "two lines": pass + "\nand more\n", "endless": strings.Repeat("a", 4096)} {
		if err := command(input, "create", "--passphrase-file", "-"); err == nil {
			t.Fatalf("created a kit from %s input", name)
		}
	}
	if err := command(pass+"\n", "create"); err == nil || !strings.Contains(err.Error(), "--passphrase-file -") {
		t.Fatalf("without a terminal or a file: %v, want both ways out", err)
	}
	if _, err := os.Lstat(kit); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused passphrase left a kit")
	}
	if err := command(pass+"\n", "create", "--passphrase-file", "-"); err != nil {
		t.Fatal(err)
	}
	if err := command(pass, "verify", "--passphrase-file", "-"); err != nil {
		t.Fatalf("the same passphrase without its line ending: %v", err)
	}
	if err := command("another recovery phrase\n", "verify", "--passphrase-file", "-"); err == nil {
		t.Fatal("another passphrase opened the kit")
	}
}

// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// A200-L2: --rewrap-keystore needs the key store, the KEK that sealed it and
// the adapter it moves to, and a missing KEK is an error rather than a fresh
// key that would open nothing.
func TestRewrapKeystoreNeedsTheKEKThatSealedItA200L2(t *testing.T) {
	dir := t.TempDir()
	keystore, kekFile := filepath.Join(dir, "keys"), filepath.Join(dir, "kek.bin")
	if err := os.Mkdir(keystore, 0o700); err != nil {
		t.Fatal(err)
	}
	const keyRef = "arn:aws:kms:us-east-1:111122223333:key/signer-ca"
	for name, args := range map[string][5]string{
		"no key store": {"", kekFile, "awskms", keyRef, "/usr/local/bin/trstctl-kms-wrap"},
		"no KEK":       {keystore, "", "awskms", keyRef, "/usr/local/bin/trstctl-kms-wrap"},
		"no key ref":   {keystore, kekFile, "awskms", "", "/usr/local/bin/trstctl-kms-wrap"},
	} {
		err := runRewrapKeystore(args[0], args[1], "", args[2], args[3], args[4], time.Second, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--rewrap-keystore needs") {
			t.Fatalf("%s: %v, want the inputs named", name, err)
		}
	}
	// The custom wrap command is optional, as when serving: without it the
	// built-in adapter for the provider wraps the key store.
	for _, wrapCommand := range []string{"/usr/local/bin/trstctl-kms-wrap", ""} {
		err := runRewrapKeystore(keystore, kekFile, "", "awskms", keyRef, wrapCommand, time.Second, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "load the key store's KEK") {
			t.Fatalf("missing KEK with wrap command %q = %v, want the KEK refusal", wrapCommand, err)
		}
	}
	if _, err := os.Stat(kekFile); !os.IsNotExist(err) {
		t.Fatalf("the re-wrap created a KEK in place of the missing one (%v)", err)
	}
}

// c0032Store makes a key store sealed under the KEK at kekFile holding one
// signer key, and returns that key's public half.
func c0032Store(t *testing.T, keystore, kekFile string) []byte {
	t.Helper()
	wrapper, err := kek.LoadOrCreate(kekFile)
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	server, err := signing.NewPersistentServer(signing.NewKeyStore(keystore, wrapper))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.GenerateKey(context.Background(), &signerpb.GenerateKeyRequest{
		Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, RequestedId: "issuing-key",
	}); err != nil {
		t.Fatal(err)
	}
	return c0032PublicKey(t, keystore, kekFile)
}

// c0032StoreKey adds the signer key id to the key store, sealed under the KEK
// at kekFile (created when absent). The key is made in a store of its own and
// its file copied in, so a store can hold keys sealed under different KEKs.
func c0032StoreKey(t *testing.T, keystore, kekFile, id string) []byte {
	t.Helper()
	scratch := filepath.Join(t.TempDir(), "keys")
	wrapper, err := kek.LoadOrCreate(kekFile)
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	server, err := signing.NewPersistentServer(signing.NewKeyStore(scratch, wrapper))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.GenerateKey(context.Background(), &signerpb.GenerateKeyRequest{
		Algorithm: signerpb.Algorithm_ALGORITHM_ECDSA_P256, RequestedId: id,
	}); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(filepath.Join(scratch, id+".key")) // #nosec G304 -- test-only path under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(keystore, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keystore, id+".key"), sealed, 0o600); err != nil { // #nosec G703 -- test-only path under t.TempDir (CWE-22)
		t.Fatal(err)
	}
	return c0032PublicKeyOf(t, scratch, kekFile, id)
}

// c0032PublicKey opens the key store cold under the KEK at kekFile.
func c0032PublicKey(t *testing.T, keystore, kekFile string) []byte {
	t.Helper()
	return c0032PublicKeyOf(t, keystore, kekFile, "issuing-key")
}

func c0032PublicKeyOf(t *testing.T, keystore, kekFile, id string) []byte {
	t.Helper()
	wrapper, err := kek.Load(kekFile)
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	server, err := signing.NewPersistentServer(signing.NewKeyStore(keystore, wrapper))
	if err != nil {
		t.Fatalf("open the key store under %s: %v", kekFile, err)
	}
	resp, err := server.GetPublicKey(context.Background(), &signerpb.GetPublicKeyRequest{Handle: &signerpb.KeyHandle{Id: id}})
	if err != nil {
		t.Fatalf("the key does not open under %s: %v", kekFile, err)
	}
	return resp.GetPublicKey()
}

// C0032: --rewrap-keystore --rewrap-to-kek moves a key store from the KEK the
// control plane can also read onto the signer's own. The same key then opens
// under the new KEK and no longer under the old one, and the original store
// is kept for rollback.
func TestC0032RewrapKeystoreMovesToTheSignersOwnKEK(t *testing.T) {
	dir := t.TempDir()
	keystore, shared, own := filepath.Join(dir, "keys"), filepath.Join(dir, "deployment-kek.bin"), filepath.Join(dir, "signer-kek.bin")
	before := c0032Store(t, keystore, shared)

	for name, args := range map[string][3]string{
		"both destinations": {keystore, shared, own},
		"same file":         {keystore, shared, shared},
	} {
		provider := ""
		if name == "both destinations" {
			provider = "awskms"
		}
		if err := runRewrapKeystore(args[0], args[1], args[2], provider, "", "", time.Second, io.Discard); err == nil {
			t.Fatalf("%s: the re-wrap ran", name)
		}
	}
	var out strings.Builder
	if err := runRewrapKeystore(keystore, shared, own, "", "", "", time.Second, &out); err != nil {
		t.Fatalf("re-wrap: %v", err)
	}
	if after := c0032PublicKey(t, keystore, own); string(after) != string(before) {
		t.Fatal("the key changed across the re-wrap")
	}
	old, err := kek.Load(shared)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Destroy()
	if server, err := signing.NewPersistentServer(signing.NewKeyStore(keystore, old)); err == nil {
		if _, err := server.GetPublicKey(context.Background(), &signerpb.GetPublicKeyRequest{Handle: &signerpb.KeyHandle{Id: "issuing-key"}}); err == nil {
			t.Fatal("the deployment KEK still opens the re-wrapped key store")
		}
	}
	backups, _ := filepath.Glob(keystore + ".pre-rewrap-*")
	if len(backups) != 1 || !strings.Contains(out.String(), backups[0]) {
		t.Fatalf("rollback copy not kept or not reported: %v / %s", backups, out.String())
	}
	if info, err := os.Stat(own); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the new KEK is not an owner-only file: %v", err)
	}
}

// C0032: --kek-migrate-from moves an older install's key store onto the
// signer's own KEK once, before serving. A fresh install migrates nothing, a
// second start does nothing, and a store that is not under the named KEK
// stops the start with the store untouched.
func TestC0032KEKMigrateFromRunsOnceAndOnlyWhenNeeded(t *testing.T) {
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	t.Run("an older install", func(t *testing.T) {
		dir := t.TempDir()
		keystore, shared, own := filepath.Join(dir, "keys"), filepath.Join(dir, "deployment-kek.bin"), filepath.Join(dir, "own", "kek.bin")
		if err := os.Mkdir(filepath.Dir(own), 0o700); err != nil {
			t.Fatal(err)
		}
		before := c0032Store(t, keystore, shared)
		moved, err := migrateKeystoreKEK(keystore, own, shared, now, io.Discard)
		if err != nil || !moved {
			t.Fatalf("first start: moved=%v err=%v", moved, err)
		}
		if after := c0032PublicKey(t, keystore, own); string(after) != string(before) {
			t.Fatal("the key changed across the migration")
		}
		moved, err = migrateKeystoreKEK(keystore, own, shared, now.Add(time.Hour), io.Discard)
		if err != nil || moved {
			t.Fatalf("second start: moved=%v err=%v", moved, err)
		}
		if backups, _ := filepath.Glob(keystore + ".pre-rewrap-*"); len(backups) != 1 {
			t.Fatalf("rollback copies = %v, want one", backups)
		}
	})
	t.Run("a fresh install", func(t *testing.T) {
		dir := t.TempDir()
		keystore, shared, own := filepath.Join(dir, "keys"), filepath.Join(dir, "deployment-kek.bin"), filepath.Join(dir, "signer-kek.bin")
		// The control plane's KEK exists; the signer's key store does not yet.
		deployment, err := kek.LoadOrCreate(shared)
		if err != nil {
			t.Fatal(err)
		}
		deployment.Destroy()
		if moved, err := migrateKeystoreKEK(keystore, own, shared, now, io.Discard); err != nil || moved {
			t.Fatalf("fresh start: moved=%v err=%v", moved, err)
		}
		before := c0032Store(t, keystore, own)
		if moved, err := migrateKeystoreKEK(keystore, own, shared, now, io.Discard); err != nil || moved {
			t.Fatalf("restart of a fresh install: moved=%v err=%v", moved, err)
		}
		if after := c0032PublicKey(t, keystore, own); string(after) != string(before) {
			t.Fatal("a restart changed a fresh install's key store")
		}
	})
	t.Run("a store under some other key", func(t *testing.T) {
		dir := t.TempDir()
		keystore, other, shared, own := filepath.Join(dir, "keys"), filepath.Join(dir, "other.bin"), filepath.Join(dir, "deployment-kek.bin"), filepath.Join(dir, "signer-kek.bin")
		before := c0032Store(t, keystore, other)
		deployment, err := kek.LoadOrCreate(shared)
		if err != nil {
			t.Fatal(err)
		}
		deployment.Destroy()
		if _, err := migrateKeystoreKEK(keystore, own, shared, now, io.Discard); err == nil ||
			!strings.Contains(err.Error(), "opens under neither the old KEK nor the signer's own KEK") ||
			!strings.Contains(err.Error(), "restore the KEK file it was sealed under") {
			t.Fatalf("migration from the wrong KEK = %v, want a refusal that says what to do", err)
		}
		if after := c0032PublicKey(t, keystore, other); string(after) != string(before) {
			t.Fatal("a refused migration changed the key store")
		}
	})
	t.Run("a restored store that is under the signer's own KEK already", func(t *testing.T) {
		dir := t.TempDir()
		keystore, shared, own := filepath.Join(dir, "keys"), filepath.Join(dir, "deployment-kek.bin"), filepath.Join(dir, "signer-kek.bin")
		before := c0032Store(t, keystore, own)
		deployment, err := kek.LoadOrCreate(shared)
		if err != nil {
			t.Fatal(err)
		}
		deployment.Destroy()
		var out strings.Builder
		moved, err := migrateKeystoreKEK(keystore, own, shared, now, &out)
		if err != nil || moved {
			t.Fatalf("restored store: moved=%v err=%v", moved, err)
		}
		if !strings.Contains(out.String(), "sealed under the signer's own KEK") {
			t.Fatalf("the start did not say that the store is settled: %q", out.String())
		}
		if after := c0032PublicKey(t, keystore, own); string(after) != string(before) {
			t.Fatal("the key changed")
		}
		if backups, _ := filepath.Glob(keystore + ".pre-rewrap-*"); len(backups) != 0 {
			t.Fatalf("a store that needed no move left rollback copies: %v", backups)
		}
		if _, err := os.Stat(keystoreKEKMarker(keystore)); err != nil {
			t.Fatalf("the settled marker is missing, so every start would look again: %v", err)
		}
	})
	t.Run("a store with some keys under each KEK", func(t *testing.T) {
		dir := t.TempDir()
		keystore, shared, own := filepath.Join(dir, "keys"), filepath.Join(dir, "deployment-kek.bin"), filepath.Join(dir, "signer-kek.bin")
		oldPublic := c0032StoreKey(t, keystore, shared, "old-key")
		newPublic := c0032StoreKey(t, keystore, own, "new-key")
		moved, err := migrateKeystoreKEK(keystore, own, shared, now, io.Discard)
		if err != nil || !moved {
			t.Fatalf("mixed store: moved=%v err=%v", moved, err)
		}
		if got := c0032PublicKeyOf(t, keystore, own, "old-key"); string(got) != string(oldPublic) {
			t.Fatal("the key that was under the old KEK changed")
		}
		if got := c0032PublicKeyOf(t, keystore, own, "new-key"); string(got) != string(newPublic) {
			t.Fatal("the key that was under the signer's KEK changed")
		}
	})
	t.Run("a store with one key under neither KEK", func(t *testing.T) {
		dir := t.TempDir()
		keystore, shared, own, other := filepath.Join(dir, "keys"), filepath.Join(dir, "deployment-kek.bin"), filepath.Join(dir, "signer-kek.bin"), filepath.Join(dir, "other.bin")
		c0032StoreKey(t, keystore, own, "own-key")
		c0032StoreKey(t, keystore, other, "stranger-key")
		before, err := os.ReadFile(filepath.Join(keystore, "stranger-key.key")) // #nosec G304 -- test-only path under t.TempDir
		if err != nil {
			t.Fatal(err)
		}
		deployment, err := kek.LoadOrCreate(shared)
		if err != nil {
			t.Fatal(err)
		}
		deployment.Destroy()
		if _, err := migrateKeystoreKEK(keystore, own, shared, now, io.Discard); err == nil ||
			!strings.Contains(err.Error(), "stranger-key.key opens under neither the old KEK nor the signer's own KEK") {
			t.Fatalf("a key under neither KEK = %v, want it named", err)
		}
		if after, _ := os.ReadFile(filepath.Join(keystore, "stranger-key.key")); string(after) != string(before) { // #nosec G304 -- test-only path under t.TempDir
			t.Fatal("a refused migration changed the key store")
		}
		if backups, _ := filepath.Glob(keystore + ".pre-rewrap-*"); len(backups) != 0 {
			t.Fatalf("a refused migration left rollback copies: %v", backups)
		}
		if _, err := os.Stat(keystoreKEKMarker(keystore)); err == nil {
			t.Fatal("a refused migration marked the store as settled")
		}
	})
	t.Run("not asked", func(t *testing.T) {
		if moved, err := migrateKeystoreKEK("/nonexistent/keys", "/nonexistent/kek", "", now, io.Discard); err != nil || moved {
			t.Fatalf("no flag: moved=%v err=%v", moved, err)
		}
	})
}

// C0032: --create-deployment-kek makes the control plane's KEK when it is
// absent, keeps an existing one, and refuses the signer's own KEK file.
func TestC0032CreateDeploymentKEK(t *testing.T) {
	dir := t.TempDir()
	deployment, own := filepath.Join(dir, "kek.bin"), filepath.Join(dir, "signer-kek.bin")
	if err := ensureDeploymentKEK("", own); err != nil {
		t.Fatal(err)
	}
	if err := ensureDeploymentKEK(deployment, own); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(deployment) // #nosec G304 -- test-only path under t.TempDir
	if err != nil || len(first) == 0 {
		t.Fatalf("deployment KEK not created: %v", err)
	}
	if err := ensureDeploymentKEK(deployment, own); err != nil {
		t.Fatal(err)
	}
	if second, _ := os.ReadFile(deployment); string(second) != string(first) { // #nosec G304 -- test-only path under t.TempDir
		t.Fatal("an existing deployment KEK was replaced")
	}
	if err := ensureDeploymentKEK(own, own); err == nil {
		t.Fatal("the signer's own KEK was accepted as the deployment KEK")
	}
}

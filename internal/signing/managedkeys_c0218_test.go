//go:build darwin || linux

// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// C0218: while another process holds the keystore's managed-key lock, a second
// runtime refuses to load state it would overwrite; once released it starts.
func TestC0218ManagedKeyRuntimeRefusesAKeystoreAnotherProcessHolds(t *testing.T) {
	root := t.TempDir()
	// A separate open file description stands in for the other signer process.
	other, err := os.OpenFile(filepath.Join(root, "managed-key-runtime.lock"), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the path is inside the test's own temporary directory (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor is a small non-negative number
		t.Fatal(err)
	}
	refused := newManagedKeyRuntime(root, map[string]crypto.RemoteKeyLifecycle{})
	if refused.loadErr == nil || !strings.Contains(refused.loadErr.Error(), "one signer per keystore") {
		t.Fatalf("runtime load error = %v, want a one-signer-per-keystore refusal", refused.loadErr)
	}
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_UN); err != nil { // #nosec G115 -- a file descriptor is a small non-negative number
		t.Fatal(err)
	}
	started := newManagedKeyRuntime(root, map[string]crypto.RemoteKeyLifecycle{})
	if started.loadErr != nil {
		t.Fatalf("runtime after the other process released: %v", started.loadErr)
	}
	started.Close()
}

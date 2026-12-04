//go:build darwin || linux

// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// managedKeyLocks records the locks this process holds. A signer process builds
// one managed-key runtime per keystore; a second runtime for the same directory
// in one process is a restart in place (as tests simulate), so it takes over the
// lock instead of being refused. The cross-process refusal is the point.
var (
	managedKeyLocksMu sync.Mutex
	managedKeyLocks   = map[string]func(){}
)

// lockManagedKeyRoot takes a non-blocking exclusive lock for the life of the
// runtime. Managed-key ownership and nonce state is loaded once and rewritten as
// whole files, so a second signer on the same keystore would overwrite it; the
// second signer refuses to start its managed-key runtime instead (C0218).
func lockManagedKeyRoot(root string) (func(), error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	managedKeyLocksMu.Lock()
	defer managedKeyLocksMu.Unlock()
	if previous := managedKeyLocks[root]; previous != nil {
		previous()
		delete(managedKeyLocks, root)
	}
	f, err := os.OpenFile(filepath.Join(root, "managed-key-runtime.lock"), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- fixed lock name under the operator-selected signer keystore (CWE-22)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- file descriptors are small non-negative ints
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another signer process already runs managed keys on %s; managed keys need one signer per keystore", root)
		}
		return nil, err
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115 -- file descriptors are small non-negative ints
			_ = f.Close()
		})
	}
	managedKeyLocks[root] = release
	return release, nil
}

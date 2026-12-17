// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
)

// ErrEmbeddedStoreInUse reports that another process already runs the embedded
// event broker on this store directory.
//
// The embedded broker's file store has one writer. A second broker opened on
// the same directory loads the same head and both then assign the same next
// sequence, so one of the two events is overwritten on disk without an error.
// An admin command started beside a running control plane did exactly that.
var ErrEmbeddedStoreInUse = errors.New("events: the embedded event store is in use by a running trstctl process; stop it first, or use its API, or run nats.mode external")

// embeddedStoreLockName is the lock file inside the store directory. It holds
// no data; the operating system drops the lock when the process ends.
const embeddedStoreLockName = ".trstctl-embedded.lock"

// embeddedStoreLockWait covers a restart, where the old process is still
// closing its broker when the new one opens.
const embeddedStoreLockWait = 3 * time.Second

var embeddedStoreLocks = struct {
	sync.Mutex
	held map[*natsserver.Server]*os.File
}{held: map[*natsserver.Server]*os.File{}}

// lockEmbeddedStore takes the store directory's exclusive lock for this
// process, creating the directory when it is new.
func lockEmbeddedStore(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("events: embedded store dir: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(dir, embeddedStoreLockName), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the operator-configured store directory plus a fixed name.
	if err != nil {
		return nil, fmt.Errorf("events: embedded store lock: %w", err)
	}
	deadline := time.Now().Add(embeddedStoreLockWait)
	for {
		locked, err := tryStoreDirLock(file)
		if err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("events: embedded store lock: %w", err)
		}
		if locked {
			return file, nil
		}
		if !time.Now().Before(deadline) {
			_ = file.Close()
			return nil, ErrEmbeddedStoreInUse
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func holdEmbeddedStoreLock(srv *natsserver.Server, file *os.File) {
	embeddedStoreLocks.Lock()
	defer embeddedStoreLocks.Unlock()
	embeddedStoreLocks.held[srv] = file
}

// releaseEmbeddedStoreLock runs after the broker has stopped writing.
func releaseEmbeddedStoreLock(srv *natsserver.Server) {
	embeddedStoreLocks.Lock()
	file := embeddedStoreLocks.held[srv]
	delete(embeddedStoreLocks.held, srv)
	embeddedStoreLocks.Unlock()
	releaseStoreDirLockFile(file)
}

func releaseStoreDirLockFile(file *os.File) {
	if file == nil {
		return
	}
	_ = unlockStoreDir(file)
	_ = file.Close()
}

// LockIdleEmbeddedStore lends the existing broker lease to an offline
// snapshot. Never create or repair an event store while checking a backup.
// Closing the returned file releases the lease on the standalone platforms.
func LockIdleEmbeddedStore(root *os.Root) (*os.File, error) {
	st, err := root.Lstat(embeddedStoreLockName)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("events: invalid embedded lease file")
	}
	f, err := root.OpenFile(embeddedStoreLockName, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		_ = f.Close()
		return nil, errors.New("events: embedded lease file changed")
	}
	if ok, err := tryStoreDirLock(f); err != nil || !ok {
		_ = f.Close()
		return nil, errors.Join(ErrEmbeddedStoreInUse, err)
	}
	return f, nil
}

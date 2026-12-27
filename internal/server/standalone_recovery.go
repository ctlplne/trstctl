// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/events"
)

// These commands work on an installer-managed evaluation root, never on
// individual tenants or a configured external database.
func standaloneKey(file string) (*seal.LocalKEK, error) {
	buf, err := secretfile.LoadProtectedExact(file, 32)
	if err != nil {
		return nil, fmt.Errorf("standalone: use a private 32-byte key file: %w", err)
	}
	defer buf.Destroy()
	return seal.NewLocalKEK(buf.Bytes())
}

func offlineLayout(root *os.Root) error {
	for _, name := range []string{"data", "data/postgres", "data/postgres/db", "data/nats", "data/nats/jetstream", "data/signer/keys"} {
		st, err := root.Lstat(name)
		if err != nil || !st.IsDir() {
			return fmt.Errorf("standalone: expected an existing evaluation with %s", name)
		}
	}
	for _, name := range []string{"data/postgres/db/PG_VERSION", "data/postgres/db/global/pg_control", "data/nats/.trstctl-embedded.lock", "data/signer/sign-auth.bin", "data/auth/session.secret", "data/secrets/kek.bin"} {
		st, err := root.Lstat(name)
		if err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("standalone: missing or unsafe %s", name)
		}
	}
	if _, err := root.Lstat("data/postgres/db/postmaster.pid"); !errors.Is(err, fs.ErrNotExist) {
		return errors.New("standalone: stop the running database cleanly before backup. If the previous run crashed, restart it and shut down normally")
	}
	return nil
}

func checkNewStandalonePath(path string) error {
	if path == "" {
		return errors.New("standalone: destination required")
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return errors.New("standalone: choose a new destination. Existing files, links and directories cannot be replaced")
	}
	// Follow the same parent custody rules as private key creation. All
	// temporary files and restore stages live beside the final destination.
	return secretfile.CheckDestination(path)
}

func outsideStandalone(home fs.FileInfo, file string) error {
	dir, err := filepath.Abs(filepath.Dir(file))
	if err != nil {
		return err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	for {
		info, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if os.SameFile(info, home) {
			return errors.New("standalone: keep the archive and key outside the installation")
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
		dir = filepath.Dir(dir)
	}
}

// BackupStandalone publishes only a complete, independently re-opened
// snapshot. Older binaries do not take the database lease, so check their
// postmaster marker as well as the existing embedded broker lock.
func BackupStandalone(ctx context.Context, home, path, keyFile string) (backup.StandaloneSummary, error) {
	var result backup.StandaloneSummary
	if err := checkNewStandalonePath(path); err != nil {
		return result, err
	}
	st, err := os.Lstat(home)
	if err != nil {
		return result, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return result, errors.New("standalone: use an owned private evaluation directory (0700), not a symlink")
	}
	for _, file := range []string{path, keyFile} {
		if err = outsideStandalone(st, file); err != nil {
			return result, err
		}
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return result, err
	}
	defer func() { _ = root.Close() }()
	current, err := root.Stat(".")
	if err != nil || !os.SameFile(st, current) {
		return result, errors.New("standalone: evaluation directory changed")
	}
	if err = offlineLayout(root); err != nil {
		return result, err
	}
	pg, err := lockBundledDirectory(filepath.Join(home, "data/postgres"), true)
	if err != nil {
		return result, err
	}
	defer func() { _ = pg.Close() }()
	broker, err := root.OpenRoot("data/nats")
	if err != nil {
		return result, err
	}
	defer func() { _ = broker.Close() }()
	lease, err := events.LockIdleEmbeddedStore(broker)
	if err != nil {
		return result, err
	}
	defer func() { _ = lease.Close() }()
	if err = offlineLayout(root); err != nil {
		return result, err
	}
	key, err := standaloneKey(keyFile)
	if err != nil {
		return result, err
	}
	defer key.Destroy()
	f, err := os.CreateTemp(filepath.Dir(path), ".trstctl-backup-*")
	if err != nil {
		return result, err
	}
	tmp := f.Name()
	published := false
	defer func() {
		if !published {
			_ = os.Remove(tmp)
		}
	}()
	result, err = backup.WriteStandalone(ctx, root, f, key)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return result, err
	}
	checked, err := readStandalone(ctx, nil, tmp, key)
	if err != nil {
		return result, err
	}
	if checked != result {
		return result, errors.New("standalone: archived inventory did not match verification")
	}
	if err = offlineLayout(root); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	err = publishStandalone(tmp, path)
	published = err == nil
	return result, err
}

func readStandalone(ctx context.Context, dst *os.Root, path string, key seal.KeyWrapper) (backup.StandaloneSummary, error) {
	var result backup.StandaloneSummary
	if err := secretfile.CheckDestination(path); err != nil {
		return result, err
	}
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return result, err
	}
	defer func() { _ = parent.Close() }()
	before, err := parent.Lstat(filepath.Base(path))
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 {
		return result, errors.New("standalone: expected a private regular archive")
	}
	f, err := parent.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return result, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(before, st) {
		return result, errors.New("standalone: archive changed while opening")
	}
	return backup.ReadStandalone(ctx, dst, f, key)
}

// VerifyStandalone checks every authenticated byte without creating plaintext files.
func VerifyStandalone(ctx context.Context, path, keyFile string) (backup.StandaloneSummary, error) {
	key, err := standaloneKey(keyFile)
	if err != nil {
		return backup.StandaloneSummary{}, err
	}
	defer key.Destroy()
	return readStandalone(ctx, nil, path, key)
}

// emptyHome reports whether home is an existing, private and empty directory of
// this account, such as the state folder that a system package makes. Nothing is
// there to replace.
func emptyHome(home string) bool {
	st, err := os.Lstat(home)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
		return false
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() {
		return false
	}
	entries, err := os.ReadDir(home)
	return err == nil && len(entries) == 0
}

// moveIntoStandalone publishes a verified stage inside an empty home, whose own
// parent this account may not write. It takes back what it moved if a move fails.
func moveIntoStandalone(stage, home string) error {
	entries, err := os.ReadDir(stage)
	if err != nil {
		return err
	}
	for i, entry := range entries {
		if err := publishStandalone(filepath.Join(stage, entry.Name()), filepath.Join(home, entry.Name())); err != nil {
			for _, moved := range entries[:i] {
				err = errors.Join(err, publishStandalone(filepath.Join(home, moved.Name()), filepath.Join(stage, moved.Name())))
			}
			return err
		}
	}
	return os.Remove(stage)
}

// RestoreStandalone never writes into an existing installation: home must not
// exist, or be empty. Stage privately and publish only after the end marker and
// layout both verify.
func RestoreStandalone(ctx context.Context, home, path, keyFile string) (backup.StandaloneSummary, error) {
	var result backup.StandaloneSummary
	into := emptyHome(home)
	beside, publish := filepath.Dir(home), publishStandalone
	if into {
		beside, publish = home, moveIntoStandalone
	} else if err := checkNewStandalonePath(home); err != nil {
		return result, err
	}
	key, err := standaloneKey(keyFile)
	if err != nil {
		return result, err
	}
	defer key.Destroy()
	stage, err := os.MkdirTemp(beside, ".trstctl-restore-*")
	if err != nil {
		return result, err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(stage)
		}
	}()
	root, err := os.OpenRoot(stage)
	if err != nil {
		return result, err
	}
	result, err = readStandalone(ctx, root, path, key)
	if err == nil {
		err = offlineLayout(root)
	}
	if err = errors.Join(err, root.Close(), ctx.Err()); err != nil {
		return result, err
	}
	err = publish(stage, home)
	published = err == nil
	return result, err
}

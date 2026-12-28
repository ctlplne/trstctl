// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// Signatures and digests say that a backup is the one that was written. They do
// not say that it can be restored: a row that the database refuses on the way in
// passes both. The only proof is a restore, into a database, event store and
// folder that are thrown away, through the path that a real restore takes.

// errRehearsalUnavailable marks a rehearsal that could not run here. It says
// nothing about the backup.
var errRehearsalUnavailable = errors.New("the restore could not be rehearsed here")

// rehearseRestore restores the backup in dir into a throwaway target. nil means
// that the database half went in under every constraint and trigger.
func rehearseRestore(ctx context.Context, cfg *config.Config, dir string, extraMigrations []fs.FS, factories ...EditionProjectionOptionsFactory) error {
	// Where a signer of its own could only refuse to start, its refusal on the terminal
	// reads like a failed check, so the running signer is asked at once.
	running := !childSignerCanStart(cfg.Signer) && cfg.Signer.Mode == config.SignerExternal && externalSignerAnswers(ctx, cfg.Signer)
	err := rehearseRestoreWith(ctx, cfg, dir, running, extraMigrations, factories)
	// A signer with a key of its own, as in the Compose stack, cannot be run on
	// the restored copy of its store here. The running signer holds those keys,
	// so the second attempt asks it, and writes into the throwaway folder only.
	if !running && errors.Is(err, errSignerCustodyUnavailable) && cfg.Signer.Mode == config.SignerExternal && externalSignerAnswers(ctx, cfg.Signer) {
		err = rehearseRestoreWith(ctx, cfg, dir, true, extraMigrations, factories)
	}
	// The host's limits, and a signer that cannot open the key store here, are no
	// fault of the backup.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, syscall.ENOSPC) || errors.Is(err, fs.ErrPermission) || errors.Is(err, errSignerCustodyUnavailable) ||
		databaseOutOfReach(err) {
		return fmt.Errorf("%w: %v", errRehearsalUnavailable, err)
	}
	return err
}

// childSignerCanStart reports whether the signing process starts here: it refuses a system
// whose memory it cannot protect unless the settings allow that for development.
func childSignerCanStart(signer config.Signer) bool {
	return runtime.GOOS == "linux" || signer.AllowInsecureDevNonLinux
}

func rehearseRestoreWith(ctx context.Context, cfg *config.Config, dir string, runningSigner bool, extraMigrations []fs.FS, factories []EditionProjectionOptionsFactory) error {
	target, drop, err := createEphemeralDatabase(ctx, cfg.Postgres.DSN)
	if err != nil {
		return fmt.Errorf("%w: it needs a database user that may create a database: %v", errRehearsalUnavailable, err)
	}
	defer drop()
	if target == "" {
		return fmt.Errorf("%w: the PostgreSQL connection is not written as a postgres:// URL", errRehearsalUnavailable)
	}
	root, err := os.MkdirTemp("", "trstctl-restore-rehearsal-")
	if err != nil {
		return fmt.Errorf("%w: %v", errRehearsalUnavailable, err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	rehearsal, err := isolatedRestoreConfig(cfg, target, root)
	if err != nil {
		return fmt.Errorf("%w: %v", errRehearsalUnavailable, err)
	}
	if runningSigner {
		// The key store and authorization secret that the restore writes stay
		// in the throwaway folder.
		keys, secretFile := rehearsal.Signer.KeyStoreDir, rehearsal.Signer.AuthSecretFile
		rehearsal.Signer = cfg.Signer
		rehearsal.Signer.KeyStoreDir, rehearsal.Signer.AuthSecretFile = keys, secretFile
	}
	_, err = runFullRestore(ctx, &rehearsal, dir, true, false, extraMigrations, factories...)
	return err
}

// databaseOutOfReach holds when PostgreSQL had no room or no answer for the
// rehearsal, which says nothing about the rows in the backup: connection
// limits, disk and memory (class 53), shutdown (57) and lost connections (08).
func databaseOutOfReach(err error) bool {
	var refused *pgconn.PgError
	if errors.As(err, &refused) {
		return len(refused.Code) == 5 && slices.Contains([]string{"53", "57", "08"}, refused.Code[:2])
	}
	return store.IsUnavailable(err)
}

// errBackupKeyNotNamed stops a restore, or a rehearsal of one, of a backup whose keys are
// encrypted. It says nothing against the backup.
var errBackupKeyNotNamed = errors.New("set TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE")

// withRestoreRehearsal adds to a verified backup what a rehearsal found. The
// verdict never claims more than was checked.
func withRestoreRehearsal(state UpgradeBackup, rehearse func() error) UpgradeBackup {
	if !state.Verified {
		return state
	}
	switch err := rehearse(); {
	case err == nil:
		state.Detail = "Restored into a throwaway database: the database takes every row."
	case errors.Is(err, errBackupKeyNotNamed):
		state.Detail = "Only signatures and digests were checked. The keys in the backup are encrypted: name your backup key in " +
			"TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE, and this check also tries to restore it."
	case errors.Is(err, errRehearsalUnavailable):
		state.Detail = "Only signatures and digests were checked. " + sentence(err.Error())
	default:
		state.Verified, state.Fresh, state.unusable = false, false, true
		state.Detail = "its signatures and digests are good, but a restore of it fails: " + err.Error()
	}
	return state
}

func sentence(s string) string {
	return strings.ToUpper(s[:1]) + strings.TrimSuffix(s[1:], ".") + "."
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A backup whose restore the database refuses is not "verified", and a
// rehearsal that could not run does not claim more than signatures and digests.
func TestRestoreRehearsalDecidesWhatVerifiedMeans(t *testing.T) {
	verified := UpgradeBackup{Configured: true, Verified: true, Fresh: true, TakenAt: "2026-12-27T00:00:00Z"}
	if got := withRestoreRehearsal(verified, func() error { return nil }); !got.Verified || !strings.Contains(got.Detail, "takes every row") {
		t.Fatalf("a restorable backup = %+v", got)
	}
	got := withRestoreRehearsal(verified, func() error { return errors.New("restore secret_store: owner does not exist") })
	if got.Verified || got.Fresh || !got.unusable || !strings.Contains(got.Detail, "a restore of it fails: restore secret_store") {
		t.Fatalf("a backup that a restore refuses = %+v", got)
	}
	got = withRestoreRehearsal(verified, func() error { return fmt.Errorf("%w: no permission to create a database", errRehearsalUnavailable) })
	if !got.Verified || got.unusable || !strings.HasPrefix(got.Detail, "Only signatures and digests were checked.") {
		t.Fatalf("a rehearsal that could not run = %+v", got)
	}
	// The keys in a backup are encrypted. Without the key nobody can say that it does not restore.
	got = withRestoreRehearsal(verified, func() error {
		return fmt.Errorf("restore: sensitive artifact control-plane-keys is encrypted; %w", errBackupKeyNotNamed)
	})
	if !got.Verified || got.unusable || !strings.HasPrefix(got.Detail, "Only signatures and digests were checked.") ||
		!strings.Contains(got.Detail, "TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE") {
		t.Fatalf("a rehearsal without the backup key = %+v", got)
	}
	got = withRestoreRehearsal(UpgradeBackup{Configured: true}, func() error { t.Fatal("rehearsed an unverified backup"); return nil })
	if got.Verified {
		t.Fatalf("an unverified backup = %+v", got)
	}
}

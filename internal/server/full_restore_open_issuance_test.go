// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A backup taken during issuance holds a request that was open and a delivery
// whose outcome was unknown. One restore brings it back: it asks nothing after it
// has written, holds the request for a person, and the same backup rehearses.
// A restore told not to carry such work says so before it writes anything.
func TestFullRestoreOfABackupTakenDuringIssuance(t *testing.T) {
	vh85SeedHook = func(t *testing.T, _ *config.Config, st *store.Store, _ *events.Log, _ *jose.SigningKey, tenant string, _ []projections.Option) {
		t.Helper()
		if err := st.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, attempts, receiver_pending_ids)
				VALUES ($1, 'ca.issue', convert_to('{"to":"issued","identity_id":"open-at-the-cut"}', 'UTF8'), 'open-at-the-cut', 'processing', 1,
				        ARRAY['00000000-0000-0000-0000-000000000226']::uuid[])`, tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { vh85SeedHook = nil })
	info := eventProtectionPostgresBackupFixture(t, time.Hour)

	if err := rehearseRestore(t.Context(), info.Config, info.Directory, nil); err != nil {
		t.Fatalf("rehearse the restore of a backup taken during issuance: %v", err)
	}

	target := protectedSQLRestoreTarget(t, info.Config)
	refuse := *target
	refuse.Backup.RestoreCarryUncertain = false
	_, err := RunFullRestore(t.Context(), &refuse, info.Directory)
	if err == nil || !strings.Contains(err.Error(), "Nothing was written") {
		t.Fatalf("a restore told not to carry = %v, want it refused before writing", err)
	}
	restored, err := store.Open(t.Context(), target.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restored.Close)
	var tables int
	if err := restored.SystemPool().QueryRow(t.Context(),
		`SELECT count(*) FROM pg_tables WHERE schemaname IN ('public','trstctl_recovery')`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("the refused restore left %d tables behind (%v)", tables, err)
	}

	target.Backup.RestoreCarryUncertain = true
	if _, err := RunFullRestore(t.Context(), target, info.Directory); err != nil {
		t.Fatalf("restore with the default answer: %v", err)
	}
	var got string
	if err := restored.WithTenant(t.Context(), info.Tenant, func(tx pgx.Tx) error {
		var status, reason string
		if err := tx.QueryRow(t.Context(), `SELECT status, coalesce(last_error,'') FROM outbox
			WHERE tenant_id=$1 AND idempotency_key='open-at-the-cut'`, info.Tenant).Scan(&status, &reason); err != nil {
			return err
		}
		got = fmt.Sprintf("%s %s", status, reason)
		return nil
	}); err != nil || got != "failed "+store.OpenAtRestoreClass {
		t.Fatalf("the request that was open at the backup = %q (%v), want it held for a person", got, err)
	}
}

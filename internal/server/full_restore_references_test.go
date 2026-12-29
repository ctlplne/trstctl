// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A secret with an owner and a waiting retry of an account rotation refer to rows that a full
// restore rebuilds only after it has put these back. Each of them refused the whole backup.
func TestFullRestoreBringsBackRowsThatReferToTheReadModel(t *testing.T) {
	const secretID, sessionID = "5b0c7a52-6f0b-4b52-9f0e-0c1b7a5d2e01", "5b0c7a52-6f0b-4b52-9f0e-0c1b7a5d2e02" // #nosec G101 -- row IDs of the test, no credential (CWE-798)
	vh85SeedHook = func(t *testing.T, _ *config.Config, st *store.Store, log *events.Log, _ *jose.SigningKey, tenant string, opts []projections.Option) {
		t.Helper()
		now := time.Now().UTC()
		started, err := json.Marshal(projections.PAMSessionStarted{ID: sessionID, TargetType: "postgres", TargetID: "orders",
			Role: "read", Status: "active", Subject: "operator", RequestedBy: "operator", StartedAt: now, ExpiresAt: now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(t.Context(), events.Event{Type: projections.EventPAMSessionStarted, TenantID: tenant, Data: started}); err != nil {
			t.Fatal(err)
		}
		if err := projections.New(st, opts...).ProjectCatchUp(t.Context(), log); err != nil {
			t.Fatal(err)
		}
		if err := st.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `INSERT INTO secret_store (id, tenant_id, name, sealed, version, owner_id)
				SELECT $1, $2, 'shop/db', '\x01', 1, id FROM owners WHERE tenant_id = $2 LIMIT 1`, secretID, tenant); err != nil {
				return err
			}
			_, err := tx.Exec(t.Context(), `INSERT INTO pam_account_rotation_retries (tenant_id, session_id, attempts, next_attempt_at)
				VALUES ($1, $2, 2, $3)`, tenant, sessionID, now.Add(time.Minute))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { vh85SeedHook = nil })
	info := eventProtectionPostgresBackupFixture(t, time.Hour)
	target := protectedSQLRestoreTarget(t, info.Config)
	if _, err := RunFullRestore(t.Context(), target, info.Directory); err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(t.Context(), target.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restored.Close)
	var owned, waiting int
	if err := restored.WithTenant(t.Context(), info.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM secret_store s JOIN owners o ON o.tenant_id = s.tenant_id AND o.id = s.owner_id
			WHERE s.tenant_id = $1 AND s.id = $2`, info.Tenant, secretID).Scan(&owned); err != nil {
			return err
		}
		return tx.QueryRow(t.Context(), `SELECT count(*) FROM pam_account_rotation_retries r JOIN pam_sessions s ON s.tenant_id = r.tenant_id AND s.id = r.session_id
			WHERE r.tenant_id = $1 AND r.session_id = $2 AND r.attempts = 2`, info.Tenant, sessionID).Scan(&waiting)
	}); err != nil || owned != 1 || waiting != 1 {
		t.Fatalf("restored: %d secret with its owner, %d waiting retry (%v); want one of each", owned, waiting, err)
	}
	// Outside a restore a secret still names an owner of its own organization.
	if err := restored.WithTenant(t.Context(), info.Tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE secret_store SET owner_id = gen_random_uuid() WHERE tenant_id = $1 AND id = $2`, info.Tenant, secretID)
		return err
	}); err == nil {
		t.Fatal("a secret took an owner that does not exist")
	}
}

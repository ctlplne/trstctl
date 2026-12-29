// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"trstctl.com/trstctl/internal/store"
)

// A retry after committed column expansion must finish its index online. A
// held writer makes the index wait deterministically; another application
// writer must still proceed, and the ledger must retain the shipped SQL digest.
func TestHistoricalIndexMigrationRetryKeepsApplicationWritesAvailable(t *testing.T) {
	for _, tc := range []struct {
		version        int
		index          string
		seed           string
		write          string
		afterExpansion string
	}{
		{
			version: 211, index: "connector_rollback_receipts_unordered",
			seed: `INSERT INTO connector_delivery_receipts
			 (id,tenant_id,destination,connector,target,status,attempts,fingerprint,created_at,updated_at)
			 VALUES ($1,$2,'connector.rollback','nginx','original-target','failed',7,'original-leaf',now(),now())`,
			write: `UPDATE connector_delivery_receipts SET attempts=attempts+1 WHERE tenant_id=$1 AND id=$2`,
		},
		{
			version: 219, index: "notification_delivery_receipts_command_idx",
			seed: `INSERT INTO notification_delivery_receipts
			 (id,tenant_id,destination,notification_key_digest,payload_digest,channel,attempts,delivered_at)
			 VALUES ($1,$2,'notification.send','original-command','original-payload','email',7,now())`,
			write: `UPDATE notification_delivery_receipts SET attempts=attempts+1 WHERE tenant_id=$1 AND id=$2`,
		},
		{
			version: 221, index: "tenant_members_scim_user_name_idx",
			seed: `INSERT INTO tenant_members
			 (subject,tenant_id,display_name,roles,source,status,created_at,updated_at)
			 VALUES ($1,$2,'original member',ARRAY['operator'],'manual','active',now(),now())`,
			write: `UPDATE tenant_members SET display_name=display_name || ' updated' WHERE tenant_id=$1 AND subject=$2`,
		},
		{
			version: 416, index: "pam_discovery_runs_pending_source_idx",
			seed: `INSERT INTO pam_discovery_runs
			 (id,tenant_id,provider_id,status,started_at,finished_at,requested_by)
			 VALUES ($1,$2,'source','completed',now(),now(),'operator')`,
			write:          `UPDATE pam_discovery_runs SET started_at=now() WHERE tenant_id=$1 AND id=$2`,
			afterExpansion: `UPDATE pam_discovery_runs SET status='queued' WHERE tenant_id=$1 AND id=$2`,
		},
		{
			version: 417, index: "secret_static_rotation_dependent_parent_idx",
			seed: `INSERT INTO secret_static_rotation_commands
			 (id,tenant_id,tenant_epoch,provider,secret_key,old_ref,phase,idempotency_key_digest,request_binding,created_at,updated_at)
			 VALUES ($1,$2,'epoch','postgresql','service/account','secret://old','queued','digest','binding',now(),now())`,
			write:          `UPDATE secret_static_rotation_commands SET updated_at=now() WHERE tenant_id=$1 AND id=$2`,
			afterExpansion: `UPDATE secret_static_rotation_commands SET dependent_change_id=id WHERE tenant_id=$1 AND id=$2`,
		},
		{
			version: 504, index: "issuance_requests_ticket_source_idx",
			seed: `INSERT INTO issuance_requests
			 (id,tenant_id,subject,requester,expires_at)
			 VALUES ($1,$2,'online-ticket.example.test','requester',now()+interval '1 day')`,
			write:          `UPDATE issuance_requests SET requester=requester || ' updated' WHERE tenant_id=$1 AND id=$2`,
			afterExpansion: `UPDATE issuance_requests SET ticket_source='servicenow' WHERE tenant_id=$1 AND id=$2`,
		},
		{
			version: 635, index: "notification_recovery_watch",
			seed: `INSERT INTO notification_responses
			 (notice_key,tenant_id,certificate_id,owner_id,state,decided_at,actor_ref,next_key,last_event_sequence,accepted_at)
			 VALUES ($1,$2,'71100000-0000-4000-8000-000000000003','71100000-0000-4000-8000-000000000004','accepted',now(),'original-responder','',7,now())`,
			write:          `UPDATE notification_responses SET last_event_sequence=last_event_sequence+1 WHERE tenant_id=$1 AND notice_key=$2`,
			afterExpansion: `UPDATE notification_responses SET recovery='{"state":"resolved"}',recovery_sequence=8 WHERE tenant_id=$1 AND notice_key=$2`,
		},
		{
			version: 229, index: "certificate_receipt_issuance_origin",
			seed: `INSERT INTO certificate_metadata_receipts
			 (event_id,tenant_id,event_sequence,event_digest,issuance_status,issuance_fingerprint,issuance_time)
			 VALUES ($1,$2,1,repeat('a',64),'mint','retained-leaf',now())`,
			write: `UPDATE certificate_metadata_receipts SET event_digest=repeat('b',64) WHERE tenant_id=$1 AND event_id=$2`,
		},
	} {
		t.Run(fmt.Sprint(tc.version), func(t *testing.T) {
			ctx := t.Context()
			prefix, target := splitMigrationsAtVersion(t, tc.version)
			dsn := createFreshMigrationDatabase(t)
			pool, err := pgxpool.New(ctx, dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			applyMigrationFiles(t, ctx, pool, prefix)
			if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (
			 version bigint PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(), name text, checksum text)`); err != nil {
				t.Fatal(err)
			}
			for _, m := range prefix {
				if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version,name,checksum) VALUES ($1,$2,$3)`,
					m.version, m.name, normalizedMigrationDigest([]byte(m.body))); err != nil {
					t.Fatal(err)
				}
			}
			const firstID = "71100000-0000-4000-8000-000000000001"
			const secondID = "71100000-0000-4000-8000-000000000002"
			for _, tenant := range []string{tenantA, tenantB} {
				id := firstID
				if tenant == tenantB {
					id = secondID
				}
				if _, err := pool.Exec(ctx, tc.seed, id, tenant); err != nil {
					t.Fatal(err)
				}
			}
			// Only the column expansion is committed. The index and final ledger
			// entry are absent: this is the interruption boundary being recovered.
			var statements []sqlStatement
			for _, statement := range splitStatements(target.body) {
				if strings.TrimSpace(stripSQLLineComments(statement.sql)) != "" {
					statements = append(statements, statement)
				}
			}
			switch tc.version {
			case 221, 229:
				// Column expansion is already committed by the prefix. The
				// separate online migration must not hold a transaction open.
				if !target.noTx {
					t.Fatal("index must be a no-transaction migration")
				}
			case 416, 417, 504, 635:
				execution, err := store.OnlineMigrationExecutionSQLForTest(target.name, []byte(target.body))
				if err != nil {
					t.Fatal(err)
				}
				expansion, _, ok := strings.Cut(execution, "DROP INDEX CONCURRENTLY")
				if !ok {
					t.Fatal("online plan has no post-expansion index phase")
				}
				if _, err := pool.Exec(ctx, expansion); err != nil {
					t.Fatalf("interrupted expansion: %v", err)
				}
				for _, tenant := range []string{tenantA, tenantB} {
					id := firstID
					if tenant == tenantB {
						id = secondID
					}
					if _, err := pool.Exec(ctx, tc.afterExpansion, tenant, id); err != nil {
						t.Fatal(err)
					}
				}
			default:
				if len(statements) != 2 || !strings.Contains(statements[0].sql, "ADD COLUMN") {
					t.Fatal("historical migration fixture changed")
				}
				if _, err := pool.Exec(ctx, statements[0].sql); err != nil {
					t.Fatal(err)
				}
			}
			migrator, err := store.Open(ctx, dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(migrator.Close)
			writer, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = writer.Rollback(context.Background()) }()
			if _, err := writer.Exec(ctx, tc.write, tenantA, firstID); err != nil {
				t.Fatal(err)
			}
			migrationCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- migrator.Migrate(migrationCtx) }()
			// Cleanup joins the owned migration worker before closing its pool.
			joined := false
			defer func() {
				cancel()
				_ = writer.Rollback(context.Background())
				if !joined {
					<-done
				}
			}()
			deadline := time.Now().Add(7 * time.Second)
			indexWaiting := false
			for time.Now().Before(deadline) {
				select {
				case err := <-done:
					joined = true
					t.Fatalf("migration stopped before reaching online index construction: %v", err)
				default:
				}
				if err := pool.QueryRow(ctx, `SELECT EXISTS (
				 SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
				 AND state='active' AND query ILIKE $1)`, "%CREATE%INDEX%CONCURRENTLY%"+tc.index+"%").Scan(&indexWaiting); err != nil {
					t.Fatal(err)
				}
				if indexWaiting {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !indexWaiting {
				t.Fatal("migration did not reach its concurrent index phase within seven seconds")
			}
			applicationCtx, release := context.WithTimeout(ctx, time.Second)
			defer release()
			application, err := pool.Begin(applicationCtx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = application.Rollback(context.Background()) }()
			if _, err := application.Exec(applicationCtx, "SET LOCAL ROLE trstctl_app"); err != nil {
				t.Fatal(err)
			}
			if _, err := application.Exec(applicationCtx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenantB); err != nil {
				t.Fatal(err)
			}
			tag, err := application.Exec(applicationCtx, tc.write, tenantB, secondID)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("application write blocked or lost during index construction: rows=%d error=%v", tag.RowsAffected(), err)
			}
			if err := application.Commit(applicationCtx); err != nil {
				t.Fatal(err)
			}
			if err := writer.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			err = <-done
			joined = true
			if err != nil {
				t.Fatalf("finish online migration: %v", err)
			}
			assertIndexReady(t, ctx, pool, cmp.Or(replacedIndexes[tc.index], tc.index))
			if tc.version == 635 {
				assertHistoricalOnlineLedger(t, pool, target)
				var valid bool
				if err := pool.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='notification_responses'::regclass AND conname='notification_recovery_version'`).Scan(&valid); err != nil || !valid {
					t.Fatalf("recovery check not validated: %v", err)
				}
				var preserved int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_responses WHERE tenant_id IN ($1::uuid,$2::uuid) AND actor_ref='original-responder'
				 AND last_event_sequence=8 AND recovery_sequence=8 AND recovery->>'state'='resolved'`, tenantA, tenantB).Scan(&preserved); err != nil || preserved != 2 {
					t.Fatalf("lost in-flight recovery decisions: rows=%d err=%v", preserved, err)
				}
			}
			var name, checksum string
			if err := pool.QueryRow(ctx, `SELECT name,checksum FROM schema_migrations WHERE version=$1`, tc.version).Scan(&name, &checksum); err != nil {
				t.Fatal(err)
			}
			if name != target.name || checksum != normalizedMigrationDigest([]byte(target.body)) {
				t.Fatalf("online repair rewrote historical migration identity: %s %s", name, checksum)
			}
			if err := migrator.Migrate(ctx); err != nil {
				t.Fatalf("repeat completed migration: %v", err)
			}
		})
	}
}

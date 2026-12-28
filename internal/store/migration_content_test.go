// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"trstctl.com/trstctl/internal/crypto"
	corestore "trstctl.com/trstctl/internal/store"
)

func testMigration0286RetainsCACeremonyEffectSchema(t *testing.T) {
	const stable = `SELECT tenant_id::text,ceremony_id::text,key_id::text,certificate_id::text,
		event_id,event_time::text,encode(COALESCE(event_actor,''::bytea),'hex'),actor_sha256,
		encode(COALESCE(event_payload,''::bytea),'hex'),payload_sha256,status
		FROM ca_ceremony_effect_commands ORDER BY tenant_id,ceremony_id`
	runPopulatedDefaultMigrationHarness(t, 286, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				actor := []byte(fmt.Sprintf(`{"subject":"migration-operator-%d"}`, index))
				payload := []byte(fmt.Sprintf(`{"certificate_id":"migration-leaf-%d"}`, index))
				status := "pending"
				var actorValue, payloadValue any = actor, payload
				if index == 1 {
					status, actorValue, payloadValue = "completed", nil, nil
				}
				if _, err := pool.Exec(ctx, `INSERT INTO ca_ceremony_effect_commands
					(tenant_id,ceremony_id,key_id,certificate_id,operation,event_id,event_time,
					event_actor,actor_sha256,event_payload,payload_sha256,status)
					VALUES ($1,$2,$3,$4,'release_managed_ca_leaf',$5,now(),$6,$7,$8,$9,$10)`,
					tenantID, fmt.Sprintf("28600000-0000-4000-8000-%012d", index+1),
					fmt.Sprintf("28610000-0000-4000-8000-%012d", index+1),
					fmt.Sprintf("28620000-0000-4000-8000-%012d", index+1),
					fmt.Sprintf("migration-release-%d", index+1), actorValue, crypto.SHA256Hex(actor),
					payloadValue, crypto.SHA256Hex(payload), status); err != nil {
					t.Fatalf("seed pre-0286 ceremony effect: %v", err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var count, v2 int
			if err := pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE event_schema_version=2)
				FROM ca_ceremony_effect_commands`).Scan(&count, &v2); err != nil || count != want || v2 != want {
				t.Fatalf("0286 historical release schemas: rows=%d v2=%d want=%d err=%v", count, v2, want, err)
			}
			actor, payload := []byte(`{"subject":"new-operator"}`), []byte(`{"reason":"revoked-host"}`)
			insert := `INSERT INTO ca_ceremony_effect_commands
				(tenant_id,ceremony_id,key_id,certificate_id,operation,event_id,event_time,
				 event_schema_version,event_actor,actor_sha256,event_payload,payload_sha256)
				VALUES ($1,'28600000-0000-4000-8000-000000000003',
				'28610000-0000-4000-8000-000000000003','28620000-0000-4000-8000-000000000003',
				'release_managed_ca_leaf','migration-release-3',now(),$2,$3,$4,$5,$6)`
			if _, err := pool.Exec(ctx, insert, tenantA, 3, actor, crypto.SHA256Hex(actor), payload, crypto.SHA256Hex(payload)); err != nil {
				t.Fatalf("0286 rejected new V3 release claim: %v", err)
			}
			if _, err := pool.Exec(ctx, insert, tenantB, 4, actor, crypto.SHA256Hex(actor), payload, crypto.SHA256Hex(payload)); err == nil {
				t.Fatal("0286 accepted unknown release event schema")
			}
		})
}

func testMigration0586AdmitsReferenceReleaseSchema(t *testing.T) {
	const stable = `SELECT tenant_id::text,ceremony_id::text,key_id::text,certificate_id::text,
		event_id,event_schema_version,encode(COALESCE(event_payload,''::bytea),'hex'),payload_sha256,status
		FROM ca_ceremony_effect_commands ORDER BY tenant_id,ceremony_id`
	insert := `INSERT INTO ca_ceremony_effect_commands
		(tenant_id,ceremony_id,key_id,certificate_id,operation,event_id,event_time,
		 event_schema_version,event_actor,actor_sha256,event_payload,payload_sha256)
		VALUES ($1,$2,$3,$4,'release_managed_ca_leaf',$5,now(),$6,$7,$8,$9,$10)`
	row := func(ctx context.Context, pool *pgxpool.Pool, tenantID string, n, version int) error {
		actor, payload := []byte(`{"subject":"operator"}`), []byte(fmt.Sprintf(`{"release":%d}`, n))
		return func() error {
			_, err := pool.Exec(ctx, insert, tenantID, fmt.Sprintf("58600000-0000-4000-8000-%012d", n),
				fmt.Sprintf("58610000-0000-4000-8000-%012d", n), fmt.Sprintf("58620000-0000-4000-8000-%012d", n),
				fmt.Sprintf("migration-0586-%d", n), version, actor, crypto.SHA256Hex(actor), payload, crypto.SHA256Hex(payload))
			return err
		}()
	}
	runPopulatedDefaultMigrationHarness(t, 586, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if err := row(ctx, pool, tenantID, i+1, 2+i); err != nil {
					t.Fatalf("seed pre-0586 release claim: %v", err)
				}
			}
			if err := row(ctx, pool, tenantA, 9, 4); err == nil {
				t.Fatal("before 0586 a version 4 release claim was accepted")
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			if err := row(ctx, pool, tenantA, 3, 4); err != nil {
				t.Fatalf("0586 rejected a version 4 release claim: %v", err)
			}
			if err := row(ctx, pool, tenantB, 4, 5); err == nil {
				t.Fatal("0586 accepted an unknown release event schema")
			}
			if err := row(ctx, pool, tenantB, 5, 1); err == nil {
				t.Fatal("0586 accepted a version 1 release event schema")
			}
		})
}

func testMigration0283ClaimsExistingCASignerHandles(t *testing.T) {
	const stable = `SELECT id::text, tenant_id::text, common_name, status, signer_handle
		FROM ca_authorities ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 283, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				id := fmt.Sprintf("28300000-0000-4000-8000-%012d", index+1)
				if _, err := pool.Exec(ctx, `INSERT INTO ca_authorities
					(id, tenant_id, common_name, kind, status, certificate_pem, signer_handle)
					VALUES ($1, $2, $3, 'intermediate', 'active', 'public certificate', $4)`,
					id, tenantID, fmt.Sprintf("legacy CA %d", index+1), fmt.Sprintf("legacy-handle-%d", index+1)); err != nil {
					t.Fatalf("seed pre-0283 CA: %v", err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			for index, tenantID := range []string{tenantA, tenantB} {
				var owner, ceremony, state string
				handle := fmt.Sprintf("legacy-handle-%d", index+1)
				err := pool.QueryRow(ctx, `SELECT owner_tenant_id::text, owner_ceremony_id::text, state
					FROM ca_signer_handle_claims
					WHERE tenant_id = '00000000-0000-0000-0000-000000000003'::uuid
					  AND handle_sha256 = $1`, crypto.SHA256Hex([]byte(handle))).Scan(&owner, &ceremony, &state)
				if err != nil || owner != tenantID || ceremony != fmt.Sprintf("28300000-0000-4000-8000-%012d", index+1) || state != "claimed" {
					t.Fatalf("migrated CA signer owner for %s: owner=%q ceremony=%q state=%q err=%v", handle, owner, ceremony, state, err)
				}
			}
			var count int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM ca_signer_handle_claims
				WHERE tenant_id = '00000000-0000-0000-0000-000000000003'::uuid`).Scan(&count); err != nil || count != want {
				t.Fatalf("migrated CA claims=%d want=%d err=%v", count, want, err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name)
				VALUES ('00000000-0000-0000-0000-000000000003', 'customer impersonating CA claim partition')`); err == nil {
				t.Fatal("reserved CA claim partition accepted as a customer tenant")
			}
		})
}

// Existing OIDC cookies have only tenant-local subject digests. Their global
// subject locator cannot be recovered without the original verified claim, so
// the upgrade must require reauthentication instead of leaving an unlocatable
// live cookie behind the new global logout receiver.
func TestMigration0274InvalidatesUnindexedOIDCBrowserSessions(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 274)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for _, tenantID := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO browser_sessions
		    (tenant_id, session_hash, subject_hash, expires_at, created_at, last_seen_at,
		     auth_method, oidc_provider_hash, oidc_id_token_iat)
		    VALUES ($1, repeat('a', 64), repeat('b', 64), now() + interval '1 hour',
		            now(), now(), 'oidc', repeat('c', 64), extract(epoch from now())::bigint)`, tenantID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO browser_sessions
	    (tenant_id, session_hash, subject_hash, expires_at, created_at, last_seen_at, auth_method)
	    VALUES ($1, repeat('d', 64), repeat('e', 64), now() + interval '1 hour', now(), now(), 'other')`, tenantA); err != nil {
		t.Fatal(err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var oldOIDC, otherLive, inventedLocators int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM browser_sessions
	    WHERE auth_method = 'oidc' AND revoked_at IS NULL
	      AND oidc_locator_generation = 1`).Scan(&oldOIDC); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM browser_sessions
	    WHERE auth_method = 'other' AND revoked_at IS NULL`).Scan(&otherLive); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM oidc_session_locators`).Scan(&inventedLocators); err != nil {
		t.Fatal(err)
	}
	if oldOIDC != 0 || otherLive != 1 || inventedLocators != 0 {
		t.Fatalf("upgrade left old OIDC authority=%d other live=%d invented locators=%d", oldOIDC, otherLive, inventedLocators)
	}
}

// Existing browser cookies cannot be attributed to an OIDC issuer/sid after an
// upgrade. The migration must mark them legacy (and therefore unusable) without
// inventing a provider binding or changing historical revocation timestamps.
func testMigration0272BrowserOIDCBindingStartsUnclaimed(t *testing.T) {
	const stable = `SELECT tenant_id::text, session_hash, subject_hash,
	    expires_at::text, created_at::text, last_seen_at::text, revoked_at::text
	    FROM browser_sessions ORDER BY tenant_id, session_hash`
	runPopulatedDefaultMigrationHarness(t, 272, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO browser_sessions
				    (tenant_id, session_hash, subject_hash, expires_at, created_at, last_seen_at, revoked_at)
				    VALUES ($1, $2, $3, '2026-11-01T00:00:00Z'::timestamptz,
				      '2026-10-13T00:00:00Z'::timestamptz, '2026-10-13T00:01:00Z'::timestamptz,
				      CASE WHEN $4 THEN '2026-10-13T00:02:00Z'::timestamptz ELSE NULL END)`,
					tenantID, strings.Repeat(fmt.Sprintf("%x", index+1), 64),
					strings.Repeat(fmt.Sprintf("%x", index+3), 64), index == 1); err != nil {
					t.Fatal(err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unbound bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(auth_method = 'legacy'
			    AND oidc_provider_hash IS NULL AND oidc_sid_hash IS NULL AND oidc_id_token_iat IS NULL)
			    FROM browser_sessions WHERE tenant_id IN ($1, $2)`, tenantA, tenantB).Scan(&rows, &unbound); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unbound {
				t.Fatalf("0272 falsely bound historical browser sessions: rows=%d want=%d unbound=%t", rows, want, unbound)
			}
		})
}

// 0268 gives historical member rows an unclaimed source-order slot. Existing
// active/offboarded posture and roles must survive; zero must not invent a
// newer rehire or offboard event during upgrade.
func testMigration0268TenantMemberSequenceStartsUnclaimed(t *testing.T) {
	const stable = `SELECT tenant_id::text, subject, subject_ref, display_name,
		roles::text, source, status, created_at::text, updated_at::text,
		offboarded_at::text, offboarded_by, offboard_reason
		FROM tenant_members ORDER BY tenant_id, subject`
	runPopulatedDefaultMigrationHarness(t, 268, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name)
					VALUES ($1, $2) ON CONFLICT (tenant_id) DO NOTHING`,
					tenantID, fmt.Sprintf("pre-0268-tenant-%d", index)); err != nil {
					t.Fatal(err)
				}
				status := "active"
				if index == 1 {
					status = "offboarded"
				}
				if _, err := pool.Exec(ctx, `INSERT INTO tenant_members
					(tenant_id, subject, subject_ref, display_name, roles, source,
					 status, created_at, updated_at, offboarded_at, offboarded_by, offboard_reason)
					VALUES ($1, $2, $3, $4, ARRAY['viewer'], 'scim', $5,
					 '2026-10-13T00:00:00Z'::timestamptz,
					 '2026-10-13T00:01:00Z'::timestamptz,
					 CASE WHEN $5 = 'offboarded' THEN '2026-10-13T00:01:00Z'::timestamptz ELSE NULL END,
					 'qa-operator', 'fixture')`, tenantID,
					fmt.Sprintf("pre-0268-member-%d", index), strings.Repeat(fmt.Sprintf("%x", index+1), 64),
					fmt.Sprintf("Pre 0268 Member %d", index), status); err != nil {
					t.Fatal(err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var zero bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(last_event_sequence = 0)
				FROM tenant_members WHERE subject LIKE 'pre-0268-member-%'`).Scan(&rows, &zero); err != nil {
				t.Fatal(err)
			}
			if rows != want || !zero {
				t.Fatalf("0268 invented member source order: rows=%d want=%d zero=%t", rows, want, zero)
			}
		})
}

// 0267 adds source-order memory to historical method overlays. A zero value
// means no sequence was recorded by the old schema; it must not invent an
// operator action or alter the enabled/disabled posture during upgrade.
func testMigration0267MachineAuthMethodSequenceStartsUnclaimed(t *testing.T) {
	const stable = `SELECT tenant_id::text, method_name, disabled,
		updated_at::text, updated_by
		FROM machine_auth_method_overrides ORDER BY tenant_id, method_name`
	runPopulatedDefaultMigrationHarness(t, 267, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name)
					VALUES ($1, $2) ON CONFLICT (tenant_id) DO NOTHING`,
					tenantID, fmt.Sprintf("pre-0267-tenant-%d", index)); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO machine_auth_method_overrides
					(tenant_id, method_name, disabled, updated_at, updated_by)
					VALUES ($1, 'token', $2, '2026-10-13T00:00:00Z'::timestamptz, $3)`,
					tenantID, index == 0, fmt.Sprintf("pre-0267-operator-%d", index)); err != nil {
					t.Fatal(err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var zero bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(last_event_sequence = 0)
				FROM machine_auth_method_overrides WHERE method_name = 'token'`).Scan(&rows, &zero); err != nil {
				t.Fatal(err)
			}
			if rows != want || !zero {
				t.Fatalf("0267 invented sequence for historical method overlay: rows=%d want=%d zero=%t",
					rows, want, zero)
			}
		})
}

// 0265 adds lifecycle authority to historical discovery schedules. The migration
// must preserve enabled state and source/run identity without inventing an
// operator decision; the event tail supplies later control facts.
func testMigration0265DiscoveryScheduleControlStartsUnclaimed(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, source_id::text, name,
		interval_seconds, enabled, created_at::text, updated_at::text
		FROM discovery_schedules ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 265, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				sourceID := fmt.Sprintf("26500000-0000-4000-8000-%012d", index+1)
				scheduleID := fmt.Sprintf("26510000-0000-4000-8000-%012d", index+1)
				if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name)
					VALUES ($1, $2) ON CONFLICT (tenant_id) DO NOTHING`,
					tenantID, fmt.Sprintf("pre-0265-tenant-%d", index)); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO discovery_sources
					(id, tenant_id, kind, name, config, created_at, updated_at)
					VALUES ($1::uuid, $2::uuid, 'manual', $3, '{}'::jsonb,
					'2026-10-12T12:00:00Z'::timestamptz,
					'2026-10-12T12:00:00Z'::timestamptz)`,
					sourceID, tenantID, fmt.Sprintf("pre-0265-source-%d", index)); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO discovery_schedules
					(id, tenant_id, source_id, name, interval_seconds, enabled, created_at, updated_at)
					VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 3600, $5,
					'2026-10-12T12:01:00Z'::timestamptz,
					'2026-10-12T12:01:00Z'::timestamptz)`,
					scheduleID, tenantID, sourceID, fmt.Sprintf("pre-0265-schedule-%d", index), index == 0); err != nil {
					t.Fatal(err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var noInventedConfig, noInventedControl, noInventedRetirement bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(config_event_sequence = 0),
				bool_and(control_event_sequence = 0), bool_and(retired_at IS NULL)
				FROM discovery_schedules WHERE name LIKE 'pre-0265-schedule-%'`).Scan(
				&rows, &noInventedConfig, &noInventedControl, &noInventedRetirement); err != nil {
				t.Fatal(err)
			}
			if rows != want || !noInventedConfig || !noInventedControl || !noInventedRetirement {
				t.Fatalf("0265 invented lifecycle evidence: rows=%d want=%d config=%t control=%t unretired=%t",
					rows, want, noInventedConfig, noInventedControl, noInventedRetirement)
			}
			if _, err := pool.Exec(ctx, `UPDATE discovery_schedules SET control_event_sequence = -1
				WHERE tenant_id = $1`, tenantA); err == nil {
				t.Fatal("0265 accepted a negative control sequence")
			}
			if _, err := pool.Exec(ctx, `UPDATE discovery_schedules SET retired_at = now()
				WHERE tenant_id = $1`, tenantA); err == nil {
				t.Fatal("0265 accepted an enabled retired schedule")
			}
		})
}

// 0258 adds event-control authority to existing schedule projections. Historical
// enabled/disabled rows must retain their due edge and predecessor; zero means
// they have no control event, not that a pause or retirement was inferred.
func testMigration0258SecretScheduleControlStartsUnclaimed(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, name, provider, secret_key,
		old_ref, interval_seconds, enabled, next_run_at::text,
		coalesce(last_run_id::text, ''), coalesce(last_run_at::text, ''),
		last_run_status, last_new_ref, last_error, created_at::text, updated_at::text
		FROM secret_rotation_schedules ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 258, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				enabled := index == 0
				if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name)
					VALUES ($1, $2) ON CONFLICT (tenant_id) DO NOTHING`,
					tenantID, fmt.Sprintf("pre-0258-tenant-%d", index)); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO secret_rotation_schedules
					(id, tenant_id, name, provider, secret_key, old_ref,
					 interval_seconds, enabled, next_run_at, created_at, updated_at)
					VALUES ($1::uuid, $2::uuid, $3, 'connector:ci', $4, 'version:3',
					 3600, $5, '2026-10-11T16:00:00Z'::timestamptz,
					 '2026-10-11T15:00:00Z'::timestamptz,
					 '2026-10-11T15:00:00Z'::timestamptz)`,
					fmt.Sprintf("25800000-0000-4000-8000-%012d", index+1), tenantID,
					fmt.Sprintf("pre-0258-schedule-%d", index), fmt.Sprintf("qa/pre-0258-%d", index), enabled); err != nil {
					t.Fatal(err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var noInventedControl, noInventedRetirement bool
			if err := pool.QueryRow(ctx, `SELECT count(*),
				bool_and(control_event_sequence = 0), bool_and(retired_at IS NULL)
				FROM secret_rotation_schedules WHERE name LIKE 'pre-0258-schedule-%'`).Scan(
				&rows, &noInventedControl, &noInventedRetirement); err != nil {
				t.Fatal(err)
			}
			if rows != want || !noInventedControl || !noInventedRetirement {
				t.Fatalf("0258 invented schedule control: rows=%d want=%d zero=%t unretired=%t",
					rows, want, noInventedControl, noInventedRetirement)
			}
			if _, err := pool.Exec(ctx, `UPDATE secret_rotation_schedules
				SET control_event_sequence = -1 WHERE tenant_id = $1`, tenantA); err == nil {
				t.Fatal("0258 accepted negative control event sequence")
			}
			if _, err := pool.Exec(ctx, `UPDATE secret_rotation_schedules
				SET retired_at = now() WHERE tenant_id = $1`, tenantA); err == nil {
				t.Fatal("0258 accepted an enabled retired schedule")
			}
		})
}

// Migration 0250 must not turn a historical active key into a claimed live
// provider proof. Existing tenant rows acquire an explicit not_checked result
// and no check time; their lifecycle and public material remain byte-identical.
func testMigration0250ManagedKeyCustodyStartsUnproven(t *testing.T) {
	const stable = `SELECT tenant_id::text, provider, key_id, algorithm, version,
		state, encode(public_der, 'hex'), created_at::text, updated_at::text
		FROM managed_keys ORDER BY tenant_id, provider, key_id`
	runPopulatedDefaultMigrationHarness(t, 250, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx,
					`INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)
					 ON CONFLICT (tenant_id) DO NOTHING`,
					tenantID, fmt.Sprintf("pre-0250-tenant-%d", index)); err != nil {
					t.Fatalf("seed pre-0250 tenant %s: %v", tenantID, err)
				}
				state := "active"
				if index == 1 {
					state = "superseded"
				}
				if _, err := pool.Exec(ctx, `INSERT INTO managed_keys
					(tenant_id, provider, key_id, algorithm, version, state,
					 public_der, created_at, updated_at)
					VALUES ($1, 'aws-kms', $2, 'RSA-2048', 1, $3, $4,
					        '2026-10-01T00:00:00Z'::timestamptz,
					        '2026-10-01T00:00:01Z'::timestamptz)`,
					tenantID, fmt.Sprintf("pre-0250-key-%d", index), state,
					[]byte(fmt.Sprintf("public-der-%d", index))); err != nil {
					t.Fatalf("seed pre-0250 managed key %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unchecked, undated bool
			if err := pool.QueryRow(ctx, `SELECT count(*),
				bool_and(custody_status = 'not_checked'),
				bool_and(custody_checked_at IS NULL)
				FROM managed_keys WHERE key_id LIKE 'pre-0250-key-%'`).Scan(
				&rows, &unchecked, &undated); err != nil {
				t.Fatalf("read 0250 historical custody defaults: %v", err)
			}
			if rows != want || !unchecked || !undated {
				t.Fatalf("0250 invented custody proof: rows=%d want=%d unchecked=%t undated=%t",
					rows, want, unchecked, undated)
			}
		})
}

// The new state must fit the projection constraint without rewriting historical
// event-derived rows. In particular, an old cloud zeroized claim is corrected at
// the API boundary, not by mutating the read model during migration.
func testMigration0251ManagedKeyDeletionPendingPreservesHistory(t *testing.T) {
	const stable = `SELECT tenant_id::text, provider, key_id, algorithm, version,
		state, encode(public_der, 'hex'), created_at::text, updated_at::text
		FROM managed_keys ORDER BY tenant_id, provider, key_id`
	runPopulatedDefaultMigrationHarness(t, 251, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx,
					`INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)
					 ON CONFLICT (tenant_id) DO NOTHING`, tenantID, fmt.Sprintf("pre-0251-tenant-%d", index)); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO managed_keys
					(tenant_id, provider, key_id, algorithm, version, state, public_der, created_at, updated_at)
					VALUES ($1, 'aws-kms', $2, 'ECDSA-P256', 1, 'zeroized', $3, now(), now())`,
					tenantID, fmt.Sprintf("pre-0251-key-%d", index), []byte("historical-public")); err != nil {
					t.Fatal(err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var legacy int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM managed_keys
				WHERE key_id LIKE 'pre-0251-key-%' AND state = 'zeroized'`).Scan(&legacy); err != nil {
				t.Fatal(err)
			}
			if legacy != want {
				t.Fatalf("historical zeroized rows = %d, want %d", legacy, want)
			}
			if _, err := pool.Exec(ctx, `UPDATE managed_keys SET state = 'deletion_pending'
				WHERE tenant_id = $1 AND key_id = 'pre-0251-key-0'`, tenantA); err != nil {
				t.Fatalf("new deletion_pending projection state rejected: %v", err)
			}
		})
}

// Historical pending PAM removals keep their original decision evidence. 0254
// must not invent a failed provider attempt or a retry key for those sessions.
func testMigration0254PAMRevocationFailureStartsUnknown(t *testing.T) {
	const stable = `SELECT tenant_id::text,id::text,target_type,target_id,role,status,
		subject,requested_by,reason,revocation_requested_by,revocation_reason,
		coalesce(revocation_requested_at::text,''),started_at::text,expires_at::text
		FROM pam_sessions ORDER BY tenant_id,id`
	runPopulatedDefaultMigrationHarness(t, 254, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id,name) VALUES ($1,$2)
					ON CONFLICT (tenant_id) DO NOTHING`, tenantID, fmt.Sprintf("pre-0254-%d", i)); err != nil {
					t.Fatal(err)
				}
				status, reviewer, reviewReason := "active", "", ""
				var requestedAt any
				if i == 0 {
					status, reviewer, reviewReason = "revoking", "independent-custodian", "incident containment"
					requestedAt = "2026-10-08T12:01:00Z"
				}
				if _, err := pool.Exec(ctx, `INSERT INTO pam_sessions
					(tenant_id,id,target_type,target_id,role,status,subject,requested_by,reason,
					 revocation_requested_by,revocation_reason,revocation_requested_at,started_at,expires_at)
					VALUES ($1,$2,'ssh','qa-host','user',$3,'qa-requester','qa-operator',
					 'historical access',$4,$5,$6,'2026-10-08T12:00:00Z','2026-10-08T12:10:00Z')`,
					tenantID, fmt.Sprintf("25400000-0000-4000-8000-%012d", i+1), status,
					reviewer, reviewReason, requestedAt); err != nil {
					t.Fatal(err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var noRetryKey, noFailure, noFailureTime bool
			if err := pool.QueryRow(ctx, `SELECT count(*),
				bool_and(revocation_idempotency_key=''), bool_and(revocation_failure=''),
				bool_and(revocation_failed_at IS NULL) FROM pam_sessions WHERE target_id='qa-host'`).
				Scan(&rows, &noRetryKey, &noFailure, &noFailureTime); err != nil {
				t.Fatal(err)
			}
			if rows != want || !noRetryKey || !noFailure || !noFailureTime {
				t.Fatalf("0254 invented failed removal or retry: rows=%d/%d key=%t failure=%t time=%t",
					rows, want, noRetryKey, noFailure, noFailureTime)
			}
		})
}

// Migration 0294 adds the adopted-predecessor column to delivery receipts. A
// receipt written before it was never accompanied by an adoption report, so
// the default must be empty and nothing else about the row may change.
func TestMigration0294LeavesExistingReceiptsWithoutAnAdoptedPredecessor(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 294)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const tenant = "11111111-1111-4111-8111-111111111111"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO connector_delivery_receipts
		(id, tenant_id, outbox_id, destination, connector, target, fingerprint, status, attempts, reason, detail, rollback_ref, idempotency_key, created_at, updated_at)
		VALUES ('29400000-0000-4000-8000-000000000001', $1, 294, 'connector.deploy', 'nginx', 'edge', 'pre-294', 'delivered', 1, 'agent_delivered', 'delivered by enrolled agent', 'restore previous certificate for edge', 'pre-294', '2026-09-01T00:00:00Z', '2026-09-01T00:00:00Z')`,
		tenant); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("seed pre-0294 receipt: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const stable = `SELECT id::text,tenant_id::text,outbox_id,destination,connector,target,fingerprint,status,attempts,reason,detail,rollback_ref,idempotency_key,created_at::text,updated_at::text
		FROM connector_delivery_receipts ORDER BY id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 1 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0294 changed an existing receipt: %d/%s before, %d/%s after", beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var adopted string
	if err := pool.QueryRow(ctx, `SELECT adopted_predecessor_fingerprint FROM connector_delivery_receipts WHERE id='29400000-0000-4000-8000-000000000001'`).Scan(&adopted); err != nil || adopted != "" {
		t.Fatalf("0294 adopted predecessor for a pre-existing receipt = %q err=%v, want empty", adopted, err)
	}
}

// Migration 0293 adds the provenance column to the upstream ARI projection.
// Every row that exists before it was bound by an authenticated issuer, the
// only binding that existed, so the default must say exactly that and nothing
// else about the row may change.
func TestMigration0293LabelsExistingARIRowsAsAuthenticatedIssuer(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 293)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const tenant = "11111111-1111-4111-8111-111111111111"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO acme_upstream_ari
		(tenant_id, certificate_id, authority_id, certificate_id_ari, fingerprint, status,
		 window_start, window_end, updated_at, fetched_at, next_poll_at, failure_count, error_class, event_sequence)
		VALUES ($1,'29300000-0000-4000-8000-000000000001','public-acme','AQID.BAUG','pre-293','ready',
		 '2026-09-01T00:00:00Z','2026-09-02T00:00:00Z','2026-08-31T00:00:00Z','2026-08-31T00:00:00Z','2026-08-31T06:00:00Z',0,'',41)`,
		tenant); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("seed pre-0293 observation: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const stable = `SELECT tenant_id::text,certificate_id::text,authority_id,certificate_id_ari,fingerprint,status,
		window_start::text,window_end::text,updated_at::text,fetched_at::text,next_poll_at::text,failure_count,error_class,event_sequence
		FROM acme_upstream_ari ORDER BY tenant_id,certificate_id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 1 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0293 changed an existing observation: %d/%s before, %d/%s after", beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var provenance string
	if err := pool.QueryRow(ctx, `SELECT provenance FROM acme_upstream_ari WHERE certificate_id='29300000-0000-4000-8000-000000000001'`).Scan(&provenance); err != nil || provenance != "authenticated_issuer" {
		t.Fatalf("0293 provenance for a pre-existing row = %q err=%v, want authenticated_issuer", provenance, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE acme_upstream_ari SET provenance='guessed' WHERE certificate_id='29300000-0000-4000-8000-000000000001'`); err == nil {
		t.Fatal("0293 accepted a provenance outside the closed set")
	}
}

// Migration 0247 must not guess an external ACME authority for old leaves.
// The separate cursor starts at zero even when the ordinary projection is
// already ahead, so retained issuance events can repair provenance on upgrade.
func TestMigration0247PreservesLegacyCertificatesAndRecoveryCursor(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 247)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for _, row := range []struct{ tenant, id, fingerprint string }{
		{"11111111-1111-4111-8111-111111111111", "24700000-0000-4000-8000-000000000001", "pre-247-a"},
		{"22222222-2222-4222-8222-222222222222", "24700000-0000-4000-8000-000000000002", "pre-247-b"},
	} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, row.tenant); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,source,created_at)
			VALUES($1,$2,'legacy.example.test',$3,'external-ca:old-observation','2026-09-01T00:00:00Z')`,
			row.id, row.tenant, row.fingerprint); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("seed pre-0247 certificate: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit pre-0247 certificate: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE projection_checkpoint SET applied_seq=41 WHERE id=1`); err != nil {
		t.Fatalf("seed pre-0247 checkpoint: %v", err)
	}
	const stable = `SELECT id::text,tenant_id::text,subject,fingerprint,source,created_at::text
		FROM certificates WHERE id IN ('24700000-0000-4000-8000-000000000001','24700000-0000-4000-8000-000000000002')
		ORDER BY tenant_id,id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 2 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0247 changed legacy certificate content: %d/%s before, %d/%s after",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var guessed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM certificates
		WHERE id IN ('24700000-0000-4000-8000-000000000001','24700000-0000-4000-8000-000000000002')
		AND issuing_external_ca_id<>''`).Scan(&guessed); err != nil || guessed != 0 {
		t.Fatalf("0247 invented external issuer provenance: count=%d err=%v", guessed, err)
	}
	var applied, inspected int64
	if err := pool.QueryRow(ctx, `SELECT applied_seq,external_issuer_checked_through FROM projection_checkpoint WHERE id=1`).Scan(&applied, &inspected); err != nil || applied != 41 || inspected != 0 {
		t.Fatalf("0247 recovery cursor: applied=%d inspected=%d err=%v", applied, inspected, err)
	}
}

// Migration 0311 adds the derivation columns and their recovery cursor. It
// must not change a legacy certificate or invent a derivation: the derived
// origin comes only from the projection's replay of the retained event, which
// the cursor (starting at zero while the projection is ahead) triggers.
func TestMigration0311PreservesLegacyCertificatesAndDerivationCursor(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 311)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for _, row := range []struct{ tenant, id, fingerprint, origin string }{
		{"11111111-1111-4111-8111-111111111111", "31100000-0000-4000-8000-000000000001", "pre-311-a", ""},
		{"22222222-2222-4222-8222-222222222222", "31100000-0000-4000-8000-000000000002", "pre-311-b", "requester"},
	} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, row.tenant); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,source,created_at,key_origin)
			VALUES($1,$2,'legacy.example.test',$3,'protocol:acme','2026-07-01T00:00:00Z',$4)`,
			row.id, row.tenant, row.fingerprint, row.origin); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("seed pre-0311 certificate: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit pre-0311 certificate: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE projection_checkpoint SET applied_seq=57 WHERE id=1`); err != nil {
		t.Fatalf("seed pre-0311 checkpoint: %v", err)
	}
	const stable = `SELECT id::text,tenant_id::text,subject,fingerprint,source,created_at::text,key_origin
		FROM certificates WHERE id IN ('31100000-0000-4000-8000-000000000001','31100000-0000-4000-8000-000000000002')
		ORDER BY tenant_id,id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 2 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0311 changed legacy certificate content: %d/%s before, %d/%s after",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var invented int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM certificates
		WHERE id IN ('31100000-0000-4000-8000-000000000001','31100000-0000-4000-8000-000000000002')
		AND (key_origin_derivation<>'' OR key_origin_proof_event_id<>'')`).Scan(&invented); err != nil || invented != 0 {
		t.Fatalf("0311 invented a key origin derivation: count=%d err=%v", invented, err)
	}
	var applied, inspected int64
	if err := pool.QueryRow(ctx, `SELECT applied_seq,key_origin_derivation_checked_through FROM projection_checkpoint WHERE id=1`).Scan(&applied, &inspected); err != nil || applied != 57 || inspected != 0 {
		t.Fatalf("0311 derivation cursor: applied=%d inspected=%d err=%v", applied, inspected, err)
	}
}

// Migration 0244 must leave an old managed-CA receipt unclaimed until the
// retained issuance event is replayed. A pre-upgrade checkpoint may already be
// ahead of that event, so the new inspection cursor starts at zero while the
// original applied sequence remains unchanged.
func TestMigration0244PreservesLegacyCAReceiptAndRecoveryCursor(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 244)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const tenant = "11111111-1111-4111-8111-111111111111"
	if _, err := pool.Exec(ctx, `INSERT INTO certificate_metadata_receipts
		(tenant_id,event_sequence,event_id,event_digest,issuance_status)
		VALUES ($1,17,'legacy-managed-ca-event',repeat('a',64),'mint')`, tenant); err == nil {
		t.Fatal("pre-upgrade receipt unexpectedly accepted a mint without fingerprint and issuance time")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO certificate_metadata_receipts
		(tenant_id,event_sequence,event_id,event_digest,issuance_status)
		VALUES ($1,17,'legacy-managed-ca-event',repeat('a',64),'unverifiable')`, tenant); err != nil {
		t.Fatalf("seed pre-upgrade receipt: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE projection_checkpoint SET applied_seq=41 WHERE id=1`); err != nil {
		t.Fatalf("seed pre-upgrade projection checkpoint: %v", err)
	}
	const stable = `SELECT tenant_id::text,event_sequence,event_id,event_digest,issuance_status
		FROM certificate_metadata_receipts
		WHERE tenant_id='11111111-1111-4111-8111-111111111111'::uuid ORDER BY event_sequence`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 1 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0244 changed legacy receipt content: %d/%s before, %d/%s after",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var projected bool
	if err := pool.QueryRow(ctx, `SELECT legacy_inventory_projected FROM certificate_metadata_receipts
		WHERE tenant_id=$1 AND event_sequence=17`, tenant).Scan(&projected); err != nil || projected {
		t.Fatalf("0244 invented legacy inventory completion: projected=%v err=%v", projected, err)
	}
	var applied, inspected int64
	if err := pool.QueryRow(ctx, `SELECT applied_seq,legacy_managed_ca_inventory_checked_through
		FROM projection_checkpoint WHERE id=1`).Scan(&applied, &inspected); err != nil || applied != 41 || inspected != 0 {
		t.Fatalf("0244 recovery cursor: applied=%d inspected=%d err=%v", applied, inspected, err)
	}
}

// The outcome column classifies old committed receipts as applied without
// changing their event identity or digest. Rejected-domain is reserved for new
// projection writes; the constraint must reject any other classification.
func TestMigration0237PreservesProviderAuthorityReceipts(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 237)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const authority = "00000000-0000-0000-0000-000000000000"
	for seq, eventID := range []string{"provider-event-1", "provider-event-2"} {
		if _, err := pool.Exec(ctx, `INSERT INTO provider_authority_projection_receipts
			(tenant_id,event_sequence,event_id,event_digest)
			VALUES ($1,$2,$3,repeat('a',64))`, authority, seq+1, eventID); err != nil {
			t.Fatalf("seed receipt %d: %v", seq+1, err)
		}
	}
	const stable = `SELECT tenant_id::text,event_sequence,event_id,event_digest
		FROM provider_authority_projection_receipts ORDER BY tenant_id,event_sequence`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 2 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0237 changed committed receipt evidence: %d/%s before, %d/%s after",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var applied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM provider_authority_projection_receipts
		WHERE tenant_id=$1 AND outcome='applied'`, authority).Scan(&applied); err != nil || applied != 2 {
		t.Fatalf("0237 legacy receipt outcomes: applied=%d err=%v", applied, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO provider_authority_projection_receipts
		(tenant_id,event_sequence,event_id,event_digest,outcome)
		VALUES ($1,3,'provider-event-3',repeat('b',64),'rejected_domain')`, authority); err != nil {
		t.Fatalf("0237 rejected-domain outcome: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE provider_authority_projection_receipts
		SET outcome='invented' WHERE tenant_id=$1 AND event_sequence=1`, authority); err == nil {
		t.Fatal("0237 accepted an unknown authority projection outcome")
	}
}

// A legacy brand has no source event revision. The migration must preserve the
// displayed brand and mark it as revision zero until replay supplies an event ID.
func TestMigration0238PreservesTenantBrands(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 238)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for i, tenant := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenant_branding
			(tenant_id,product_name,custom_domain,login_message,token_overrides)
			VALUES ($1,$2,$3,$4,$5::jsonb)`, tenant,
			fmt.Sprintf("Legacy Brand %d", i), fmt.Sprintf("brand-%d.example.test", i),
			fmt.Sprintf("Hello %d", i), `{"accent":"#123456"}`); err != nil {
			t.Fatalf("seed brand %d: %v", i, err)
		}
	}
	const stable = `SELECT tenant_id::text,product_name,custom_domain,login_message,token_overrides::text,updated_at::text
		FROM tenant_branding ORDER BY tenant_id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 2 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0238 changed legacy brand content: %d/%s before, %d/%s after",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var zeroRevisions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM tenant_branding WHERE revision='0'`).Scan(&zeroRevisions); err != nil || zeroRevisions != 2 {
		t.Fatalf("0238 legacy brand revisions: zero=%d err=%v", zeroRevisions, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE tenant_branding SET revision='event:brand-1' WHERE tenant_id=$1`, tenantA); err != nil {
		t.Fatalf("0238 current event revision update: %v", err)
	}
	var revision string
	if err := pool.QueryRow(ctx, `SELECT revision FROM tenant_branding WHERE tenant_id=$1`, tenantB).Scan(&revision); err != nil || revision != "0" {
		t.Fatalf("0238 unrelated brand revision=%q err=%v", revision, err)
	}
}

// The AWS expansion must leave every preexisting native decoy and alert intact.
func TestMigration0235PreservesNativeHoneyTokens(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 235)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for i, tenant := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id,name) VALUES ($1,$2)
			ON CONFLICT (tenant_id) DO NOTHING`, tenant, fmt.Sprintf("honey-%d", i)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO honey_tokens
			(id,tenant_id,name,placement,token_hash,state,created_at,triggered_at,trigger_method,trigger_path)
			VALUES ($1,$2,$3,$4,$5,$6,'2026-09-01T00:00:00Z',$7,$8,$9)`,
			fmt.Sprintf("23500000-0000-4000-8000-%012d", i+1), tenant,
			fmt.Sprintf("legacy-%d", i), fmt.Sprintf("vault/%d", i), fmt.Sprintf("digest-%d", i),
			[]string{"active", "triggered"}[i],
			[]any{nil, "2026-09-02T00:00:00Z"}[i],
			[]any{nil, "GET"}[i], []any{nil, "/api/v1/secrets"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	const stable = `SELECT id::text, tenant_id::text, name, placement, token_hash,
		state, created_at::text, triggered_at::text, trigger_method, trigger_path,
		revoked_at::text FROM honey_tokens ORDER BY tenant_id,id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 2 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0235 changed native decoys: before %d/%s after %d/%s",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var retained int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM honey_tokens WHERE kind='native'
		AND alarm_generation=0 AND aws_account_config_id IS NULL AND aws_account_id IS NULL
		AND aws_access_key_id IS NULL AND aws_lease_id IS NULL AND aws_regions IS NULL
		AND aws_poll_interval_seconds IS NULL`).Scan(&retained); err != nil || retained != 2 {
		t.Fatalf("0235 native defaults: retained=%d err=%v", retained, err)
	}
}

// Historical requests did not record a selected CA. The upgrade must preserve
// their decision evidence without implying that anyone chose the platform CA.
func TestMigration0232PreservesLegacyRequestsWithoutInventingIssuerChoice(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 232)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	for _, row := range []struct{ tenant, id, subject string }{
		{tenantA, "23200000-0000-4000-8000-000000000001", "legacy-a.example.test"},
		{tenantB, "23200000-0000-4000-8000-000000000002", "legacy-b.example.test"},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, $2) ON CONFLICT (tenant_id) DO NOTHING`, row.tenant, row.subject); err != nil {
			t.Fatalf("seed tenant: %v", err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO issuance_requests (id, tenant_id, subject, requester, expires_at)
			VALUES ($1, $2, $3, 'legacy-requester', '2026-10-01T00:00:00Z')`, row.id, row.tenant, row.subject); err != nil {
			t.Fatalf("seed legacy request %s: %v", row.id, err)
		}
	}
	const stable = `SELECT id::text, tenant_id::text, subject, requester, status, expires_at::text
		FROM issuance_requests ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0232 changed legacy request evidence: %d/%s before, %d/%s after", beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var total, unpinned int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE issuer_source = '' AND issuer_id = '' AND issuer_name = '')
		FROM issuance_requests`).Scan(&total, &unpinned); err != nil {
		t.Fatalf("inspect legacy CA defaults: %v", err)
	}
	if total != 2 || unpinned != 2 {
		t.Fatalf("0232 legacy requests total=%d unpinned=%d, want 2/2", total, unpinned)
	}
}

func TestMigration0199PreservesDiscoveryDeclarationsAndAddsEventOrder(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 199)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	if _, err := pool.Exec(ctx,
		`INSERT INTO tenants (tenant_id, name) VALUES ($1, 'discovery-order')`, tenantA); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO discovery_segments
		 (tenant_id, id, name, ranges, staleness_hours, excluded, exclusion_reason, created_at)
		 VALUES ($1, '10000000-0000-4000-8000-000000000199', 'legacy-dmz', ARRAY['10.19.9.0/24'], 24, false, '', now())`,
		tenantA); err != nil {
		t.Fatalf("seed pre-0199 segment: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO discovery_sources (id, tenant_id, kind, name, config, created_at, updated_at)
		 VALUES ('20000000-0000-4000-8000-000000000199', $1, 'network', 'legacy-dmz-source',
		         '{"segment":"legacy-dmz"}'::jsonb, now(), now())`, tenantA); err != nil {
		t.Fatalf("seed pre-0199 source: %v", err)
	}

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	for _, table := range []string{"discovery_segments", "discovery_sources"} {
		var count int
		var eventID *string
		var sequence int64
		if err := pool.QueryRow(ctx, fmt.Sprintf(
			`SELECT count(*), max(projection_event_id), max(projection_event_sequence) FROM %s WHERE tenant_id = $1`, table),
			tenantA).Scan(&count, &eventID, &sequence); err != nil {
			t.Fatalf("inspect migrated %s: %v", table, err)
		}
		if count != 1 || eventID != nil || sequence != 0 {
			t.Fatalf("migrated %s = rows:%d event:%v seq:%d, want preserved legacy row with null/0 binding",
				table, count, eventID, sequence)
		}
		if _, err := pool.Exec(ctx, fmt.Sprintf(
			`UPDATE %s SET projection_event_sequence = -1 WHERE tenant_id = $1`, table), tenantA); err == nil {
			t.Fatalf("0199 accepted negative event sequence for %s", table)
		}
	}
	if _, err := pool.Exec(ctx,
		`UPDATE discovery_sources
		    SET projection_event_id = 'B9lfHQKCESZ8LmpgH87px7', projection_event_sequence = 7
		  WHERE tenant_id = $1 AND id = '20000000-0000-4000-8000-000000000199'`, tenantA); err != nil {
		t.Fatalf("0199 rejected the event log's NUID identity format: %v", err)
	}
}

func TestMigration0198PreservesRunsAndFencesRetryLineageByTenant(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 198)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	for index, tenantID := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)`, tenantID, fmt.Sprintf("discovery-retry-%d", index)); err != nil {
			t.Fatalf("seed tenant %s: %v", tenantID, err)
		}
		if _, err := pool.Exec(ctx,
			`INSERT INTO discovery_sources (id, tenant_id, kind, name, config, created_at, updated_at)
			 VALUES ($1, $2, 'network', $3, '{}'::jsonb, now(), now())`,
			fmt.Sprintf("20000000-0000-4000-8000-00000000019%d", 8+index), tenantID, fmt.Sprintf("source-%d", index)); err != nil {
			t.Fatalf("seed source %s: %v", tenantID, err)
		}
		if _, err := pool.Exec(ctx,
			`INSERT INTO discovery_runs (id, tenant_id, source_id, status, dry_run, requested_by, created_at)
			 VALUES ($1, $2, $3, 'failed', false, 'migration-test', now())`,
			fmt.Sprintf("30000000-0000-4000-8000-00000000019%d", 8+index), tenantID,
			fmt.Sprintf("20000000-0000-4000-8000-00000000019%d", 8+index)); err != nil {
			t.Fatalf("seed failed run %s: %v", tenantID, err)
		}
	}

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var retryOf *string
	if err := pool.QueryRow(ctx,
		`SELECT retry_of_run_id::text FROM discovery_runs WHERE tenant_id = $1 AND id = '30000000-0000-4000-8000-000000000198'`,
		tenantA).Scan(&retryOf); err != nil {
		t.Fatalf("read migrated original: %v", err)
	}
	if retryOf != nil {
		t.Fatalf("historical run gained retry lineage %q", *retryOf)
	}

	if _, err := pool.Exec(ctx,
		`INSERT INTO discovery_runs
		 (id, tenant_id, source_id, retry_of_run_id, status, dry_run, requested_by, created_at)
		 VALUES ('30000000-0000-4000-8000-000000000200', $1,
		         '20000000-0000-4000-8000-000000000198',
		         '30000000-0000-4000-8000-000000000198', 'queued', false, 'migration-test', now())`, tenantA); err != nil {
		t.Fatalf("insert same-tenant retry lineage: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO discovery_runs
		 (id, tenant_id, source_id, retry_of_run_id, status, dry_run, requested_by, created_at)
		 VALUES ('30000000-0000-4000-8000-000000000201', $1,
		         '20000000-0000-4000-8000-000000000199',
		         '30000000-0000-4000-8000-000000000198', 'queued', false, 'migration-test', now())`, tenantB); err == nil {
		t.Fatal("0198 accepted cross-tenant discovery retry lineage")
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO discovery_runs
		 (id, tenant_id, source_id, retry_of_run_id, status, dry_run, requested_by, created_at)
		 VALUES ('30000000-0000-4000-8000-000000000202', $1,
		         '20000000-0000-4000-8000-000000000198',
		         '30000000-0000-4000-8000-000000000202', 'queued', false, 'migration-test', now())`, tenantA); err == nil {
		t.Fatal("0198 accepted self-referential discovery retry lineage")
	}
}

func TestMigration0197KeepsExistingRoutesManualAndConstrainsAutomaticScopes(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 197)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `INSERT INTO notification_routing_policies
		(id, tenant_id, name, channels_by_severity, default_channels, created_at, updated_at)
		VALUES ('10000000-0000-4000-8000-000000000197', $1, 'legacy-manual', '{}'::jsonb, '["email"]'::jsonb, now(), now())`, tenantA); err != nil {
		t.Fatalf("seed pre-0197 route: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var kind, ref string
	if err := pool.QueryRow(ctx, `SELECT scope_kind, scope_ref FROM notification_routing_policies WHERE tenant_id = $1 AND id = '10000000-0000-4000-8000-000000000197'`, tenantA).Scan(&kind, &ref); err != nil {
		t.Fatal(err)
	}
	if kind != "manual" || ref != "" {
		t.Fatalf("legacy route scope = %q/%q, want manual with empty ref", kind, ref)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_routing_policies
		(id, tenant_id, name, scope_kind, scope_ref, channels_by_severity, default_channels, created_at, updated_at)
		VALUES ('10000000-0000-4000-8000-000000000198', $1, 'workspace-one', 'workspace', 'certificate-lifecycle', '{}'::jsonb, '["email"]'::jsonb, now(), now())`, tenantA); err != nil {
		t.Fatalf("insert valid workspace route: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_routing_policies
		(id, tenant_id, name, scope_kind, scope_ref, channels_by_severity, default_channels, created_at, updated_at)
		VALUES ('10000000-0000-4000-8000-000000000199', $1, 'workspace-duplicate', 'workspace', 'certificate-lifecycle', '{}'::jsonb, '["slack"]'::jsonb, now(), now())`, tenantA); err == nil {
		t.Fatal("0197 allowed two automatic rules to own the same tenant workspace")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_routing_policies
		(id, tenant_id, name, scope_kind, scope_ref, channels_by_severity, default_channels, created_at, updated_at)
		VALUES ('10000000-0000-4000-8000-000000000200', $1, 'bad-owner', 'owner', 'plain-owner-id', '{}'::jsonb, '["email"]'::jsonb, now(), now())`, tenantB); err == nil {
		t.Fatal("0197 accepted an owner rule without the owner/<id> namespace")
	}
}

// contentPrefixVersion is the historical schema point the SCHEMA-003 content test
// migrates TO before seeding. Every table the test populates (read-model owners +
// certificates, independent-state ssh_keys, sealed-blob secret_store + credentials,
// the outbox, and idempotency_keys) exists by this migration, so the rows can be
// seeded, then the REMAINING migrations (which include additive ALTERs to a
// populated outbox at 0032 and a populated certificates at 0036, plus a
// CONCURRENTLY-built index) are applied over real data.
const contentPrefixVersion = 31

var valueChangingMigrationContentHarnesses = map[int]bool{
	724: true, // TestMigrations0724And0725StartJobsAndDestinationsWithoutAnAnswer
	725: true, // TestMigrations0724And0725StartJobsAndDestinationsWithoutAnAnswer
	726: true, // TestMigration0726KeepsEmergencyCertificates
	649: true, // TestMigration0649SupersedesWhatItsClientReplaced
	647: true, // TestMigrationDataContentBackfills/0647_secret_rotation_value_form
	643: true, // TestMigrationDataContentBackfills/0643_outbox_outage_attempts
	636: true, // TestMigrationDataContentBackfills/0636_expiry_interim
	624: true, // TestMigrationDataContentBackfills/0624_pam_personal_sessions_require_opt_in
	617: true, // TestMigrationDataContentBackfills/0617_application_backends_start_unreviewed
	609: true, // TestMigrationDataContentBackfills/0609_switching_wave_authority
	593: true, // TestMigrationDataContentBackfills/0593_local_credential_sources
	595: true, // TestMigrationDataContentBackfills/0595_setup_issuer_selection
	621: true, // TestMigration0621KeepsLocalAdministratorGrants
	599: true, // TestMigrationDataContentBackfills/0599_administrator_invitations
	598: true, // TestMigrationDataContentBackfills/0598_local_passkey_accounts
	597: true, // TestMigrationDataContentBackfills/0597_passkey_challenges
	596: true, // TestMigrationDataContentBackfills/0596_tenant_local_signin_policy
	590: true, // TestMigrationDataContentBackfills/0590_local_credentials_keep_their_hash_and_setup_secrets_start_as_setup
	548: true, // TestMigrationDataContentBackfills/0548_discovery_sources_start_without_a_configurer
	547: true, // TestMigrationDataContentBackfills/0547_mdm_poll_schedules_start_without_a_configurer
	546: true, // TestMigrationDataContentBackfills/0546_adcs_posture_rows_start_without_a_source
	545: true, // TestMigrationDataContentBackfills/0545_attester_trust_sources_start_at_sequence_zero
	544: true, // TestMigrationDataContentBackfills/0544_spiffe_upstream_jwt_keys_start_unattributed_and_unserved
	543: true, // TestMigrationDataContentBackfills/0543_kubernetes_cluster_controllers_backfill_only_unambiguous_bindings
	539: true, // TestMigrationDataContentBackfills/0539_discovery_sources_start_without_preparation_authority
	527: true, // TestMigrationDataContentBackfills/0527_member_recovery_state_starts_clear
	518: true, // TestMigrationDataContentBackfills/0518_external_observer_configurer_starts_unknown
	517: true, // TestMigrationDataContentBackfills/0517_ticket_intake_configurer_starts_unknown
	516: true, // TestMigrationDataContentBackfills/0516_deployment_target_configurers_start_unknown
	515: true, // TestMigrationDataContentBackfills/0515_held_external_ca_profile_starts_unknown
	511: true, // TestMigrationDataContentBackfills/0511_legacy_attester_trust_requires_admin_review
	509: true, // TestMigrationDataContentBackfills/0509_dns01_private_egress_starts_unadmitted
	508: true, // TestMigrationDataContentBackfills/0508_provider_operator_revision_starts_unknown
	507: true, // TestMigrationDataContentBackfills/0507_recording_headers_start_empty
	506: true, // TestMigrationDataContentBackfills/0506_switching_private_watch_starts_unattributed
	505: true, // TestMigrationDataContentBackfills/0505_notification_channels_start_unattributed
	504: true, // TestMigrationDataContentBackfills/0504_ticket_intake_source_starts_unattributed
	500: true, // TestMigrationDataContentBackfills/0500_api_token_minter_starts_unattributed
	554: true, // TestMigrationDataContentBackfills/0554_api_token_minted_via_starts_empty
	558: true, // TestMigrationDataContentBackfills/0558_agent_certificate_binding_parent_starts_empty
	559: true, // TestMigrationDataContentBackfills/0559_provider_breakglass_approver_email_starts_empty
	560: true, // TestMigrationDataContentBackfills/0560_browser_session_saml_session_index_starts_empty
	561: true, // TestMigrationDataContentBackfills/0561_workload_attester_max_age_starts_unlimited
	565: true, // TestMigrationDataContentBackfills/0565_notification_channel_endpoint_starts_clear
	563: true, // TestMigrationDataContentBackfills/0563_attester_trust_commands_start_without_tombstone
	562: true, // TestMigrationDataContentBackfills/0562_provider_breakglass_grants_start_without_recorded_policy
	569: true, // TestMigrationDataContentBackfills/0569_existing_tenants_keep_unkeyed_privacy_references
	571: true, // TestMigrationDataContentBackfills/0571_usage_windows_start_without_replica
	589: true, // TestMigrationDataContentBackfills/0589_install_claims_start_without_a_claim_digest
	574: true, // TestMigrationDataContentBackfills/0574_federation_peers_start_without_tenant_holds
	577: true, // TestMigration0577KeepsDecisionsAndMarksNoneSoleOperator
	578: true, // TestMigration0578KeepsCeremonyApprovalsAndMarksNoneSoleOperator
	502: true, // TestMigration0502KeepsV1ReceiptsUnverifiedUntilAuthenticatedBackfill (new gate writes no legacy rows)
	472: true, // TestMigration0472KeepsScopedSyncsOnTheDefaultInterval
	473: true, // TestMigration0473KeepsCertificatesWithNoEnrollmentPath
	655: true, // TestMigrations0655And0656KeepRowsAndStartWithUnknownFacts
	656: true, // TestMigrations0655And0656KeepRowsAndStartWithUnknownFacts
	657: true, // TestMigration0657KeepsFindingsAndStartsWithNoneReported
	659: true, // TestMigrations0655And0656KeepRowsAndStartWithUnknownFacts
	660: true, // TestMigration0660KeepsApprovalsAndTokensAndNamesNobody
	661: true, // TestMigration0661KeepsApprovalsAndClaimsNoStanding
	662: true, // TestMigration0662KeepsCeremonies
	663: true, // TestMigration0663TakesTrustAnchorsOutOfUse
	664: true, // TestMigration0664KeepsImportedRows
	665: true, // TestMigration0665KeepsProjectMembersAsOrdinaryGrants
	666: true, // TestMigration0666KeepsInvitationsAndAdmitsTheSecretsRoles
	672: true, // TestMigration0672KeepsSchedulesAndNamesNobody
	673: true, // TestMigration0673KeepsTokensWithoutALimit
	677: true, // TestMigration0677KeepsCertificatesAndProposesNoOwner
	678: true, // TestMigration0678KeepsTargetsAtTheirFirstRevision
	681: true, // TestMigration0681KeepsRotationsWithoutAnotherTry
	697: true, // TestMigration0697KeepsWhatTheProviderMayDo
	698: true, // TestMigration0698KeepsEnrollmentTokens
	699: true, // TestMigrations0699And0704KeepApprovalRequests
	701: true, // TestMigration0701KeepsAgentIDs
	711: true, // TestMigration0711KeepsRenewalWindows
	714: true, // TestMigration0714KeepsTokensAndNamesNoOwner
	715: true, // TestMigration0715KeepsCommandsAndSyncs
	722: true, // TestMigration0722CountsEarlierAgentCertificatesAsUsed
	723: true, // TestMigration0723KeepsThePersonalKeyRule
	728: true, // TestMigration0728LetsAssistantKeysRead
	454: true, // TestMigration0454KeepsPilotsAndRequiresNoObservedTraffic
	456: true, // TestMigration0456KeepsCryptoAssetsAndNamesNoImportSource
	453: true, // TestMigration0453KeepsFeedsAndStartsWithNoClientCertificate
	452: true, // TestMigration0452KeepsFeedsAndStartsWithNoAuthScheme
	448: true, // TestMigration0448KeepsSessionsWithoutAccountRotation
	446: true, // TestMigration0446KeepsSchedulesAndStartsWithNoLeaseTTL
	436: true, // TestMigration0436StartsRecoveryAtZeroAndMarksChangedReceipts
	420: true, // TestMigration0420PreservesLegacyNativeProgressA267
	417: true, // TestMigration0417KeepsNativeCustodyAndIsolatesDependentRotations
	416: true, // TestMigration0416KeepsCompletedDiscoveryAndAdmitsQueuedIntent
	415: true, // TestMigration0415PreservesRegistrationsAndIsolatesHostInventory
	414: true, // TestMigration0414KeepsLegacyRotationsWithoutInventingPreparation
	391: true, // TestMigration0391KeepsSessionsWithoutAGatewayEnd
	392: true, // TestMigration0392KeepsTargetsAndAdmitsRedis
	393: true, // TestMigration0393KeepsTargetsAndAdmitsMySQL
	394: true, // TestMigration0394KeepsTargetsAndAdmitsMongoDB
	395: true, // TestMigration0395KeepsTargetsAndAdmitsClickHouse
	396: true, // TestMigration0396KeepsTargetsAndAdmitsKubernetes
	397: true, // TestMigration0397KeepsBundlesWithoutDelegatedAccounts
	400: true, // TestMigration0400KeepsStagedAccountsUndismissed
	401: true, // TestMigration0401KeepsTargetsLeased
	403: true, // TestMigration0403KeepsTargetsOutOfFoldersAndTemplatesUnrecorded
	404: true, // TestMigration0404AddsNoAutomaticAuthority
	405: true, // TestMigration0405AddsNoCommandPolicyToLegacyAccess
	424: true, // TestMigration0424KeepsTemplatesWithoutClipboard
	428: true, // TestMigration0428PreservesTargetsAndAdmitsWebConsoles
	432: true, // TestMigration0432KeepsTemplatesWithoutFreshSignIn
	389: true, // TestMigration0389KeepsTargetsUnpinnedAndSessionsWithoutPrincipal
	388: true, // TestMigration0388KeepsSessionsDirectAndTargetsUnbound
	437: true, // TestMigration0437KeepsLeasesWithNoRequester
	444: true, // TestMigration0444KeepsMDMPollSchedulesAndStartsWithNoJamfAPIClient
	478: true, // TestMigration0478KeepsMDMPollSchedulesReadingComputersOnly
	479: true, // TestMigration0479KeepsDNS01ProviderConfigsWithNoPersistTarget
	480: true, // TestMigration0480KeepsFactoryBatchesWithoutDeviceAttestation
	481: true, // TestMigration0481AddsIsolatedACMEReplicaStateOnly
	482: true, // TestMigration0482KeepsSecretMovesUnchecked
	484: true, // TestMigration0484KeepsEmergencyGrantsNamingNoApprovers
	488: true, // TestMigration0488KeepsEveryReplayRecordAtItsOneUse
	490: true, // TestMigration0490KeepsCryptoAssetsAsStatedFacts
	493: true, // TestMigration0493KeepsHistoricalRotationReferenceAuthority
	494: true, // TestMigration0494KeepsLegacyRollbackPublicationUnknown
	495: true, // TestMigration0495RetainsUnclassifiedDiscoveryHistory
	496: true, // TestMigration0496KeepsHistoricalAttackPathMetadataUnverified
	497: true, // TestMigration0497IndexesExistingDeletionReceiptsWithoutChangingThem
	498: true, // TestMigration0498PreservesStagedOutboxReceipts
	442: true, // TestMigration0442KeepsSlackInstallsWithNoScopes
	382: true, // TestMigration0382KeepsLeasesWithNoRevocationMethod
	383: true, // TestMigration0383KeepsDecoyUsesAsFoundByLookup
	373: true, // TestMigration0373KeepsRotationsUnacknowledged
	372: true, // TestMigration0372KeepsRotationsAndStartsWithNoRetirementGate
	371: true, // TestMigration0371KeepsLeasesAndStartsWithNoRevocationCredential
	369: true, // TestMigration0369KeepsScopedSyncsManual
	367: true, // TestMigration0367KeepsImportBatchesAsImports
	351: true, // TestMigration0351KeepsMDMPollSchedulesAndStartsWithNoAppRegistration
	350: true, // TestMigration0350KeepsMDMPoliciesAndStartsWithNoChallengeCredential
	345: true, // TestMigrations0345Through0347PreserveDefaultIntakeCursors
	347: true, // TestMigrations0345Through0347PreserveDefaultIntakeCursors
	344: true, // TestMigration0344KeepsEdgePoliciesAndStartsWithRenewalOff
	354: true, // TestMigration0354KeepsEdgeRowsAndStartsWithoutTokenAttestation
	355: true, // TestMigration0355KeepsPAMSessionsAndStartsWithoutAnApprovalLink
	358: true, // TestMigration0358KeepsReviewItemsAndStartsWithNoOutcome
	340: true, // TestMigration0340KeepsRevocationAnswersAsEndpointChecks
	334: true, // TestMigration0334KeepsReportRunsAndStartsUnheldAndUnexpired
	332: true, // TestMigration0332KeepsStaticRotationCommandsAndStartsWithNoLeaseTTL
	321: true, // TestMigration0321KeepsKeyDomainsAndStartsWithNoNextGeneration
	286: true, // TestMigrationDataContentBackfills/0286_ca_release_schema_preserves_v2
	283: true, // TestMigrationDataContentBackfills/0283_ca_signer_claims_existing_authorities
	274: true, // TestMigration0274InvalidatesUnindexedOIDCBrowserSessions
	272: true, // TestMigrationDataContentBackfills/0272_browser_oidc_binding_starts_unclaimed
	268: true, // TestMigrationDataContentBackfills/0268_tenant_member_sequence_starts_unclaimed
	267: true, // TestMigrationDataContentBackfills/0267_machine_auth_method_sequence_starts_unclaimed
	265: true, // TestMigrationDataContentBackfills/0265_discovery_schedule_control_starts_unclaimed
	258: true, // TestMigrationDataContentBackfills/0258_secret_schedule_control_starts_unclaimed
	254: true, // TestMigrationDataContentBackfills/0254_pam_revocation_failure_starts_unknown
	253: true, // TestHistoricalOnlineMigrationRecoversInterruptedBuilds/253 proves populated N-1 -> N content and index recovery
	250: true, // TestMigrationDataContentBackfills/0250_managed_key_custody_starts_unproven
	296: true, // TestMigration0296LeavesExistingAgentsWithoutAnInventedExecutorCensus
	307: true, // TestMigration0307LeavesExistingFindingsUnresolved
	297: true, // TestMigration0297GivesExistingCampaignsNoSoak
	298: true, // TestMigration0298LeavesExistingTrustSourcesTokenBound
	300: true, // TestMigration0300CapturesExistingAgentsAsLifecycleReceipts
	301: true, // TestMigration0301LeavesExistingTenantsUnmanaged
	294: true, // TestMigration0294LeavesExistingReceiptsWithoutAnAdoptedPredecessor
	293: true, // TestMigration0293LabelsExistingARIRowsAsAuthenticatedIssuer
	247: true, // TestMigration0247PreservesLegacyCertificatesAndRecoveryCursor
	311: true, // TestMigration0311PreservesLegacyCertificatesAndDerivationCursor
	244: true, // TestMigration0244PreservesLegacyCAReceiptAndRecoveryCursor
	237: true, // TestMigration0237PreservesProviderAuthorityReceipts
	238: true, // TestMigration0238PreservesTenantBrands
	235: true, // TestMigration0235PreservesNativeHoneyTokens
	232: true, // TestMigration0232PreservesLegacyRequestsWithoutInventingIssuerChoice
	227: true, // TestMigration0227PreservesUnknownIssuanceReceipts
	228: true, // TestMigration0228PreservesMissingIssuerEventProvenance
	230: true, // TestMigration0230PreservesLegacyObservationsWithoutInventingContinuity
	226: true, // TestMigration0226RetainsUncertainRemoteDeliveries
	225: true, // TestMigration0225PreservesOnlyKnownAgentRecipients
	224: true, // TestMigration0224PreservesAuthorityWithoutInventingCompletion
	222: true, // TestMigration0222PreservesUnknownCertificateIdentity
	210: true, // TestRecentLifecycleMigrationsPreserveTenantEvidence/0210
	211: true, // TestRecentLifecycleMigrationsPreserveTenantEvidence/0211
	216: true, // TestMigration0216PreservesOriginalOutboxAndSeparatesValidation
	218: true, // TestRecentLifecycleMigrationsPreserveTenantEvidence/0218
	219: true, // TestRecentLifecycleMigrationsPreserveTenantEvidence/0219
	207: true, // TestMigration0207PreservesLegacyContentAndEnforcesTenantWatermarks
	208: true, // TestMigration0208PreservesMetadataWithoutInventingCompletion
	205: true, // TestMigration0205PreservesLegacyRowsWithoutInventingIssuance
	203: true,
	202: true,
	199: true,
	197: true,
	194: true,
	184: true,
	181: true,
	179: true,
	178: true,
	176: true,
	175: true,
	173: true,
	172: true,
	170: true,
	167: true,
	164: true,
	161: true,
	159: true,
	158: true,
	156: true,
	155: true,
	153: true,
	140: true,
	137: true,
	136: true,
	114: true,
	109: true,
	108: true,
	62:  true,
	72:  true,
	75:  true,
	77:  true,
	78:  true,
	79:  true,
	80:  true,
	81:  true,
	82:  true,
	83:  true,
	89:  true,
	90:  true,
	92:  true,
	94:  true,
	98:  true,
	100: true,
	101: true,
	102: true,
	105: true,
	106: true,
	579: true, // TestMigration0579KeepsIssuanceRequestsAndMarksNoneSoleOperator
	580: true, // TestMigration0580KeepsAccessChangeDecisionsAndMarksNoneSoleOperator
	582: true, // TestMigration0582KeepsEmergencyRowsAndMarksNoneSoleOperator
	583: true, // TestMigration0583KeepsRulesAndStandingApprovalsAndMarksNoneSoleOperator
	584: true, // TestMigration0584KeepsTokensAndMarksThemApiOrigin
	586: true, // TestMigrationDataContentBackfills/0586_ca_release_schema_admits_v4
	736: true, // shape only: no failed attempt was counted before this release
	738: true, // shape only: an empty object says that the time was not recorded
	739: true, // shape only: empty says that no device was asked yet
	740: true, // shape only: empty says that nobody allowed a software key
}

func TestMigration0184BackfillsCTWatchlistAuthorityWithoutLosingCheckpointsAUD70(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 184)
	if target.noTx || target.name != "0184_ct_watchlist_reconciliation.sql" {
		t.Fatalf("migration 0184 classification = name:%q no_tx:%t, want transactional CT watchlist migration", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	domainCreated := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	checkpointUpdated := domainCreated.Add(2 * time.Hour)
	if _, err := pool.Exec(ctx,
		`INSERT INTO ct_watched_domains (id, tenant_id, domain, created_at)
		 VALUES ('70707070-0000-4000-8000-000000000184', $1, 'legacy.example.test', $2)`,
		tenantA, domainCreated); err != nil {
		t.Fatalf("seed pre-0184 watched domain: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO ct_log_checkpoints (tenant_id, log_url, next_index, updated_at)
		 VALUES ($1, 'https://legacy.example.test/argon/', 17, $2)`,
		tenantA, checkpointUpdated); err != nil {
		t.Fatalf("seed pre-0184 checkpoint: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	var domainActive bool
	var domainActivated time.Time
	var domainRetired *time.Time
	if err := pool.QueryRow(ctx,
		`SELECT active, activated_at, retired_at
		   FROM ct_watched_domains WHERE tenant_id = $1 AND domain = 'legacy.example.test'`,
		tenantA).Scan(&domainActive, &domainActivated, &domainRetired); err != nil {
		t.Fatalf("read migrated watched domain: %v", err)
	}
	if !domainActive || !domainActivated.Equal(domainCreated) || domainRetired != nil {
		t.Fatalf("migrated watched domain = active:%t activated:%s retired:%v", domainActive, domainActivated, domainRetired)
	}

	var nextIndex int64
	var checkpointActive bool
	var checkpointActivated time.Time
	var retiredAt, polledAt *time.Time
	var status, detail string
	if err := pool.QueryRow(ctx,
		`SELECT next_index, active, activated_at, retired_at,
		        last_poll_status, last_poll_error, last_polled_at
		   FROM ct_log_checkpoints
		  WHERE tenant_id = $1 AND log_url = 'https://legacy.example.test/argon/'`,
		tenantA).Scan(&nextIndex, &checkpointActive, &checkpointActivated, &retiredAt, &status, &detail, &polledAt); err != nil {
		t.Fatalf("read migrated checkpoint: %v", err)
	}
	if nextIndex != 17 || !checkpointActive || !checkpointActivated.Equal(checkpointUpdated) ||
		retiredAt != nil || status != corestore.CTPollNever || detail != "" || polledAt != nil {
		t.Fatalf("migrated checkpoint = index:%d active:%t activated:%s retired:%v status:%q detail:%q polled:%v",
			nextIndex, checkpointActive, checkpointActivated, retiredAt, status, detail, polledAt)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE ct_log_checkpoints SET last_poll_status = 'invented'
		  WHERE tenant_id = $1 AND log_url = 'https://legacy.example.test/argon/'`, tenantA); err == nil {
		t.Fatal("migration accepted an unknown CT poll status")
	}
}

func TestMigration0181CreatesProviderOperatorLifecycleAuthorityAUD58(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 181)
	if !target.noTx || target.name != "0181_provider_operator_lifecycle.sql" {
		t.Fatalf("migration 0181 classification = name:%q no_tx:%t, want concurrent-index no-transaction upgrade", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `INSERT INTO provider_operator_delegations
		(operator_id, customer_tenant_id, operation, granted_by, granted_at)
		VALUES ('legacy-op', 'legacy-customer', 'suspend', 'legacy-admin', '2026-08-01T12:00:00Z')`); err != nil {
		t.Fatalf("seed populated pre-0181 delegation: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	var tenantID, operatorID, customerID, operation, grantedBy, source, revokedBy string
	var expiresAt, lastUsedAt, revokedAt *time.Time
	var grantedAt time.Time
	if err := pool.QueryRow(ctx, `SELECT tenant_id::text, operator_id, customer_tenant_id, operation,
		granted_by, granted_at, source, expires_at, last_used_at, revoked_at, revoked_by
		FROM provider_operator_delegations WHERE tenant_id = $1 AND operator_id = 'legacy-op'`, corestore.ZeroUUID).Scan(
		&tenantID, &operatorID, &customerID, &operation, &grantedBy, &grantedAt, &source,
		&expiresAt, &lastUsedAt, &revokedAt, &revokedBy); err != nil {
		t.Fatalf("read migrated legacy delegation: %v", err)
	}
	if tenantID != corestore.ZeroUUID || operatorID != "legacy-op" || customerID != "legacy-customer" ||
		operation != "suspend" || grantedBy != "legacy-admin" || !grantedAt.Equal(time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)) ||
		source != "legacy_local_command" || expiresAt != nil || lastUsedAt != nil || revokedAt != nil || revokedBy != "" {
		t.Fatalf("migrated legacy delegation changed content: tenant=%q operator=%q customer=%q operation=%q by=%q at=%s source=%q expiry=%v last=%v revoked=%v/%q",
			tenantID, operatorID, customerID, operation, grantedBy, grantedAt, source, expiresAt, lastUsedAt, revokedAt, revokedBy)
	}

	for _, table := range []string{"provider_operators", "provider_operator_delegations"} {
		var forced, enabled bool
		if err := pool.QueryRow(ctx,
			`SELECT relforcerowsecurity, relrowsecurity FROM pg_class WHERE oid = $1::regclass`, table,
		).Scan(&forced, &enabled); err != nil {
			t.Fatal(err)
		}
		if !forced || !enabled {
			t.Fatalf("%s RLS = forced:%t enabled:%t, want both true", table, forced, enabled)
		}
	}
	for _, column := range []string{"tenant_id", "source", "expires_at", "last_used_at", "revoked_at", "revoked_by"} {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			 WHERE table_schema = 'public' AND table_name = 'provider_operator_delegations' AND column_name = $1
		)`, column).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Errorf("provider_operator_delegations.%s is absent", column)
		}
	}
	var identityIndexUnique bool
	if err := pool.QueryRow(ctx, `SELECT indisunique
		FROM pg_index
		WHERE indexrelid = 'provider_operator_delegations_tenant_identity_idx'::regclass`,
	).Scan(&identityIndexUnique); err != nil {
		t.Fatalf("read Provider delegation identity index: %v", err)
	}
	if !identityIndexUnique {
		t.Fatal("Provider delegation tenant identity index is not unique")
	}
}

func TestMigration0180CreatesForcedRLSAuditFeedAuthorityAUD52(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 180)
	if target.noTx || target.name != "0180_audit_feeds.sql" {
		t.Fatalf("migration 0180 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	for _, table := range []string{"audit_feed_destinations", "audit_feed_deliveries"} {
		var forced, enabled bool
		if err := pool.QueryRow(ctx,
			`SELECT relforcerowsecurity, relrowsecurity FROM pg_class WHERE oid = $1::regclass`, table,
		).Scan(&forced, &enabled); err != nil {
			t.Fatalf("inspect %s RLS: %v", table, err)
		}
		if !forced || !enabled {
			t.Fatalf("%s RLS = forced:%t enabled:%t, want both true", table, forced, enabled)
		}
	}
	var tokenDefault *string
	if err := pool.QueryRow(ctx, `
		SELECT column_default
		  FROM information_schema.columns
		 WHERE table_schema = 'public' AND table_name = 'audit_feed_destinations'
		   AND column_name = 'token_ref'`).Scan(&tokenDefault); err != nil {
		t.Fatalf("inspect token_ref: %v", err)
	}
	if tokenDefault != nil {
		t.Fatalf("token_ref has default %q; credentials must remain explicit references", *tokenDefault)
	}
}

func TestMigration0179PreservesLegacyDiagnosticsAndPermitsExactOperationsAUD49(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 179)
	if target.noTx || target.name != "0179_enrollment_diagnostic_workflows.sql" {
		t.Fatalf("migration 0179 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, 'aud49')`, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO enrollment_diagnostic_observations
		       (tenant_id, source_event_id, event_sequence, protocol, step, cause, observed_at)
		VALUES ($1, 'event-legacy', 7, 'est', 'issue', 'template_acl_denied', now())`, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO enrollment_diagnostics
		       (tenant_id, protocol, step, cause, summary, remediation, actionable,
		        observed_at, observation_count, source_event_id, event_sequence)
		VALUES ($1, 'est', 'issue', 'template_acl_denied', 'legacy refusal', 'fix policy', true,
		        now(), 3, 'event-legacy', 7)`, tenantA); err != nil {
		t.Fatal(err)
	}

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	const legacyID = "legacy:est:issue:template_acl_denied"
	var projectedID, observedID string
	if err := pool.QueryRow(ctx, `
		SELECT diagnostic_id
		  FROM enrollment_diagnostics
		 WHERE tenant_id = $1 AND source_event_id = 'event-legacy'`, tenantA).Scan(&projectedID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		SELECT diagnostic_id
		  FROM enrollment_diagnostic_observations
		 WHERE tenant_id = $1 AND source_event_id = 'event-legacy'`, tenantA).Scan(&observedID); err != nil {
		t.Fatal(err)
	}
	if projectedID != legacyID || observedID != legacyID {
		t.Fatalf("legacy ids = projection:%q observation:%q, want %q", projectedID, observedID, legacyID)
	}
	var onlineIndexes, primaryKeyAttach migrationFile
	for _, migration := range orderedMigrationFiles(t) {
		switch migration.version {
		case 187:
			onlineIndexes = migration
		case 188:
			primaryKeyAttach = migration
		}
	}
	if onlineIndexes.name != "0187_reconcile_online_indexes_no_transaction.sql" || !onlineIndexes.noTx {
		t.Fatalf("migration 0187 classification = name:%q no_tx:%t", onlineIndexes.name, onlineIndexes.noTx)
	}
	if primaryKeyAttach.name != "0188_enrollment_diagnostic_primary_key_attach.sql" || primaryKeyAttach.noTx {
		t.Fatalf("migration 0188 classification = name:%q no_tx:%t", primaryKeyAttach.name, primaryKeyAttach.noTx)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{onlineIndexes, primaryKeyAttach})
	assertIndexReady(t, ctx, pool, "enrollment_diagnostic_observations_diagnostic_idx")
	assertPrimaryKeyColumns(t, ctx, pool, "enrollment_diagnostics", []string{"tenant_id", "diagnostic_id"})
	if _, err := pool.Exec(ctx, `
		INSERT INTO enrollment_diagnostics
		       (tenant_id, diagnostic_id, protocol, step, cause, summary, actionable,
		        observed_at, observation_count, source_event_id, event_sequence)
		VALUES ($1, 'exact-operation-2', 'est', 'issue', 'template_acl_denied',
		        'second exact refusal', true, now(), 1, 'event-exact-2', 8)`, tenantA); err != nil {
		t.Fatalf("new primary key still collapses distinct exact operations: %v", err)
	}
}

// TestMigrations0189And0190MakeAgentIdentityTenantScopedAGENTRACE001 proves the
// production upgrade, not merely a greenfield schema. It starts at the exact
// historical shape with PRIMARY KEY (id), preserves populated multi-tenant rows
// while the online index and catalog attach run, keeps relay foreign keys valid,
// and finally proves the same UUID may exist independently in two tenants.
func TestMigrations0189And0190MakeAgentIdentityTenantScopedAGENTRACE001(t *testing.T) {
	ctx := context.Background()
	prefix, onlineIndex := splitMigrationsAtVersion(t, 189)
	if onlineIndex.name != "0189_agents_composite_primary_key_index_no_transaction.sql" || !onlineIndex.noTx {
		t.Fatalf("migration 0189 classification = name:%q no_tx:%t", onlineIndex.name, onlineIndex.noTx)
	}
	var attach migrationFile
	for _, migration := range orderedMigrationFiles(t) {
		if migration.version == 190 {
			attach = migration
			break
		}
	}
	if attach.name != "0190_agents_composite_primary_key_attach.sql" || attach.noTx {
		t.Fatalf("migration 0190 classification = name:%q no_tx:%t", attach.name, attach.noTx)
	}

	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	assertPrimaryKeyColumns(t, ctx, pool, "agents", []string{"id"})

	for _, tenant := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)`, tenant, "agent-pk-"+tenant[:8]); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct{ id, tenant, name string }{
		{"18900000-0000-4000-8000-000000000001", tenantA, "relay-a"},
		{"18900000-0000-4000-8000-000000000002", tenantB, "relay-b"},
	} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO agents (id, tenant_id, name, status, version) VALUES ($1, $2, $3, 'active', 'pre-0190')`,
			row.id, row.tenant, row.name); err != nil {
			t.Fatal(err)
		}
	}
	const stable = `SELECT tenant_id::text, id::text, name, status, version FROM agents ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)

	applyMigrationFiles(t, ctx, pool, []migrationFile{onlineIndex, attach})
	assertPrimaryKeyColumns(t, ctx, pool, "agents", []string{"tenant_id", "id"})
	assertIndexReady(t, ctx, pool, "agents_pkey")
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != afterCount || beforeChecksum != afterChecksum {
		t.Fatalf("0189/0190 disturbed agent rows: before=%d/%s after=%d/%s",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}

	var invalidFKs int
	if err := pool.QueryRow(ctx, `
		SELECT count(*)
		  FROM pg_constraint
		 WHERE conname IN ('discovery_runs_required_agent_fk', 'discovery_runs_executed_agent_fk')
		   AND NOT convalidated`).Scan(&invalidFKs); err != nil {
		t.Fatal(err)
	}
	if invalidFKs != 0 {
		t.Fatalf("0189/0190 invalidated %d relay-to-agent foreign keys", invalidFKs)
	}

	const shared = "18900000-0000-4000-8000-000000000099"
	for _, row := range []struct{ tenant, name string }{{tenantA, "shared-a"}, {tenantB, "shared-b"}} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO agents (id, tenant_id, name, status, version) VALUES ($1, $2, $3, 'active', 'post-0190')`,
			shared, row.tenant, row.name); err != nil {
			t.Fatalf("tenant-scoped shared agent id for %s: %v", row.tenant, err)
		}
	}
}

func TestMigration0178RetiresOnlyUnnamedTicketSyncJobsAUD47(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 178)
	if target.noTx || target.name != "0178_ticket_intake_bounded_sweeps.sql" {
		t.Fatalf("migration 0178 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, 'aud47')`, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO ticket_intake_schedules
		       (tenant_id, system, instance_url, token_ref, sn_table, subject_field,
		        profile_field, interval_seconds, enabled)
		VALUES ($1, 'servicenow', 'https://now.example', 'secret://itsm/token', 'incident',
		        'u_subject', 'u_profile', 3600, true)`, tenantA); err != nil {
		t.Fatal(err)
	}
	for key, payload := range map[string]string{
		"legacy": `{"system":"servicenow","instance_url":"https://now.example","page_limit":100}`,
		"named":  `{"system":"servicenow","instance_url":"https://now.example","page_limit":100,"sweep_id":"11111111-1111-4111-8111-111111111111","read_count":0}`,
	} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status)
			VALUES ($1, 'ticket.sync', convert_to($2, 'UTF8'), $3, 'pending')`, tenantA, payload, key); err != nil {
			t.Fatalf("seed %s job: %v", key, err)
		}
	}

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	statuses := map[string]string{}
	rows, err := pool.Query(ctx, `SELECT idempotency_key, status FROM outbox WHERE tenant_id = $1 ORDER BY id`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var key, status string
		if err := rows.Scan(&key, &status); err != nil {
			t.Fatal(err)
		}
		statuses[key] = status
	}
	if statuses["legacy"] != "failed" || statuses["named"] != "pending" {
		t.Fatalf("post-migration ticket jobs = %v, want only the unnamed command retired", statuses)
	}
	var sweepID, project string
	var complete bool
	if err := pool.QueryRow(ctx, `
		SELECT coalesce(current_sweep_id::text, ''), coverage_complete, jira_project
		  FROM ticket_intake_schedules WHERE tenant_id = $1 AND system = 'servicenow'`, tenantA).
		Scan(&sweepID, &complete, &project); err != nil {
		t.Fatal(err)
	}
	if sweepID != "" || complete || project != "" {
		t.Fatalf("migrated schedule = sweep %q complete=%t project=%q, want a fresh provider-bound sweep", sweepID, complete, project)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO ticket_intake_schedules
		       (tenant_id, system, instance_url, token_ref, sn_table, jira_project,
		        subject_field, profile_field, interval_seconds, enabled)
		VALUES ($1, 'jira', 'https://acme.atlassian.net', 'secret://itsm/jira', '', 'NHI',
		        'customfield_1', 'customfield_2', 3600, true)`, tenantA); err != nil {
		t.Fatalf("bounded Jira schedule was rejected after migration: %v", err)
	}
}

func TestMigration0176RetiresOnlyCursorlessCMDBJobsAUD46(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 176)
	if target.noTx || target.name != "0176_cmdb_bounded_sweeps.sql" {
		t.Fatalf("migration 0176 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, 'aud46')`, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cmdb_reconcile_schedules
		       (tenant_id, instance_url, token_ref, interval_seconds, enabled, execution)
		VALUES ($1, 'https://now.example', 'secret://cmdb/token', 3600, true, 'relay')`, tenantA); err != nil {
		t.Fatal(err)
	}
	for key, payload := range map[string]string{
		"legacy": `{"instance_url":"https://now.example","token_ref":"secret://cmdb/token","page_limit":500}`,
		"named":  `{"instance_url":"https://now.example","token_ref":"secret://cmdb/token","page_limit":500,"sweep_id":"11111111-1111-4111-8111-111111111111","read_count":0}`,
	} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status)
			VALUES ($1, 'cmdb.sync', convert_to($2, 'UTF8'), $3, 'pending')`, tenantA, payload, key); err != nil {
			t.Fatalf("seed %s job: %v", key, err)
		}
	}

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	statuses := map[string]string{}
	rows, err := pool.Query(ctx, `SELECT idempotency_key, status FROM outbox WHERE tenant_id = $1 ORDER BY id`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var key, status string
		if err := rows.Scan(&key, &status); err != nil {
			t.Fatal(err)
		}
		statuses[key] = status
	}
	if statuses["legacy"] != "failed" || statuses["named"] != "pending" {
		t.Fatalf("post-migration CMDB jobs = %v, want only the cursorless command retired", statuses)
	}
	var sweepID string
	var complete bool
	if err := pool.QueryRow(ctx, `
		SELECT coalesce(current_sweep_id::text, ''), coverage_complete
		  FROM cmdb_reconcile_schedules WHERE tenant_id = $1`, tenantA).Scan(&sweepID, &complete); err != nil {
		t.Fatal(err)
	}
	if sweepID != "" || complete {
		t.Fatalf("migrated schedule checkpoint = sweep %q complete=%t, want a fresh named sweep on the next tick", sweepID, complete)
	}
}

// A62: an agent enrolled before the executor census exists gains an empty
// census and no reported_at, which the API reads as "never reported" rather
// than as an invented empty report.
func TestMigration0296LeavesExistingAgentsWithoutAnInventedExecutorCensus(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 296)
	if target.noTx || target.name != "0296_agent_executor_census.sql" {
		t.Fatalf("migration 0296 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	agentID := uuid(tenantA, 29601)
	if _, err := pool.Exec(ctx, `
		INSERT INTO agents (id, tenant_id, name, status, version, last_seen_at)
		VALUES ($1, $2, 'agent-before-0296', 'active', '1.0.0', now())`, agentID, tenantA); err != nil {
		t.Fatalf("seed pre-0296 agent: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	var executors, name, version string
	var reportedAt sql.NullTime
	if err := pool.QueryRow(ctx, `
		SELECT executors::text, executors_reported_at, name, version
		  FROM agents WHERE tenant_id=$1 AND id=$2`, tenantA, agentID).
		Scan(&executors, &reportedAt, &name, &version); err != nil {
		t.Fatal(err)
	}
	if executors != "{}" || reportedAt.Valid || name != "agent-before-0296" || version != "1.0.0" {
		t.Fatalf("legacy agent after 0296 = executors=%s reported_at=%v name=%q version=%q", executors, reportedAt, name, version)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE agents SET executors='[]'::jsonb WHERE tenant_id=$1 AND id=$2`, tenantA, agentID); err == nil {
		t.Fatal("0296 accepted a non-object executor census")
	}
	if _, err := pool.Exec(ctx, `
		UPDATE agents SET executors='{"version":"2.0","kinds":[]}'::jsonb, executors_reported_at=now()
		 WHERE tenant_id=$1 AND id=$2`, tenantA, agentID); err != nil {
		t.Fatalf("0296 refused a reported census: %v", err)
	}
}

// A106: a finding recorded before resolutions exist keeps its triage and
// gains no assignee, due date, evidence or acceptance: an empty resolution,
// not an invented one.
func TestMigration0307LeavesExistingFindingsUnresolved(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 307)
	if target.noTx || target.name != "0307_discovery_finding_resolution.sql" {
		t.Fatalf("migration 0307 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	sourceID, runID, findingID := uuid(tenantA, 30701), uuid(tenantA, 30702), uuid(tenantA, 30703)
	if _, err := pool.Exec(ctx, `
		INSERT INTO discovery_sources (id, tenant_id, kind, name, created_at, updated_at)
		VALUES ($1, $2, 'ct_log', 'ct-before-0307', now(), now())`, sourceID, tenantA); err != nil {
		t.Fatalf("seed pre-0307 source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO discovery_runs (id, tenant_id, source_id, status, created_at)
		VALUES ($1, $2, $3, 'succeeded', now())`, runID, tenantA, sourceID); err != nil {
		t.Fatalf("seed pre-0307 run: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO discovery_findings (id, tenant_id, run_id, source_id, kind, ref, provenance, discovered_at, triage_status, triage_reason)
		VALUES ($1, $2, $3, $4, 'ct_unexpected_issuance', 'edge.example.test', 'ct:log', now(), 'dismissed', 'expected issuer')`,
		findingID, tenantA, runID, sourceID); err != nil {
		t.Fatalf("seed pre-0307 finding: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	var status, reason, assignee, evidence string
	var due, accepted sql.NullTime
	if err := pool.QueryRow(ctx, `
		SELECT triage_status, triage_reason, triage_assignee, triage_due_at, triage_evidence_ref, risk_accepted_until
		  FROM discovery_findings WHERE tenant_id=$1 AND id=$2`, tenantA, findingID).
		Scan(&status, &reason, &assignee, &due, &evidence, &accepted); err != nil {
		t.Fatal(err)
	}
	if status != "dismissed" || reason != "expected issuer" || assignee != "" || due.Valid || evidence != "" || accepted.Valid {
		t.Fatalf("legacy finding after 0307 = status=%q reason=%q assignee=%q due=%v evidence=%q accepted=%v",
			status, reason, assignee, due, evidence, accepted)
	}
}

func TestMigration0173PreservesExistingAgentsAndRequiresCompleteCensusEvidence(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 173)
	if target.noTx || target.name != "0173_agent_relay_plugin_census.sql" {
		t.Fatalf("migration 0173 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	agentID := uuid(tenantA, 17301)
	if _, err := pool.Exec(ctx, `
		INSERT INTO agents (id, tenant_id, name, status, version, last_seen_at)
		VALUES ($1, $2, 'relay-before-0173', 'active', '1.0.0', now())`, agentID, tenantA); err != nil {
		t.Fatalf("seed pre-0173 agent: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	var plugins string
	var statement, signer string
	var signature []byte
	var reportedAt sql.NullTime
	if err := pool.QueryRow(ctx, `
		SELECT relay_plugins::text, relay_plugins_statement, relay_plugins_signature,
		       relay_plugins_signer_fingerprint, relay_plugins_reported_at
		  FROM agents WHERE tenant_id=$1 AND id=$2`, tenantA, agentID).
		Scan(&plugins, &statement, &signature, &signer, &reportedAt); err != nil {
		t.Fatal(err)
	}
	if plugins != "[]" || statement != "" || len(signature) != 0 || signer != "" || reportedAt.Valid {
		t.Fatalf("legacy agent gained invented census evidence: plugins=%s statement=%q signature=%x signer=%q reported_at=%v",
			plugins, statement, signature, signer, reportedAt)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE agents SET relay_plugins_reported_at=now()
		 WHERE tenant_id=$1 AND id=$2`, tenantA, agentID); err == nil {
		t.Fatal("0173 accepted reported_at without a signed statement and signer evidence")
	}
	if _, err := pool.Exec(ctx, `
		UPDATE agents
		   SET relay_plugins='[]'::jsonb,
		       relay_plugins_statement='trstctl-agent-plugin-census/v1 signed-empty',
		       relay_plugins_signature=decode('abcd', 'hex'),
		       relay_plugins_signer_fingerprint=$3,
		       relay_plugins_reported_at=now()
		 WHERE tenant_id=$1 AND id=$2`, tenantA, agentID, strings.Repeat("a", 64)); err != nil {
		t.Fatalf("0173 refused a complete signed-empty census projection: %v", err)
	}
}

func TestMigration0172BackfillsTruthfulEdgeCustodyAndConstrainsNewRows(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 172)
	if target.noTx || target.name != "0172_edge_ca_key_custody.sql" {
		t.Fatalf("migration 0172 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	segmentID := uuid(tenantA, 17201)
	delegationID := uuid(tenantA, 17202)
	caID := uuid(tenantA, 17203)
	if _, err := pool.Exec(ctx, `
		INSERT INTO edge_segment_policies
		       (tenant_id, segment_id, enabled, attestation_roots_pem,
		        permitted_dns_domains, excluded_dns_domains, updated_at, event_sequence)
		VALUES ($1, $2, true, ARRAY['root'], ARRAY['edge.example.test'], ARRAY[]::text[], now(), 1)`,
		tenantA, segmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO edge_delegations
		       (tenant_id, id, segment_id, ca_id, host, common_name, serial,
		        certificate_pem, permitted_dns_domains, excluded_dns_domains,
		        attested_key_sha256, attestation_cert_sha256, status,
		        not_before, not_after, revoked_at, revoke_reason,
		        created_at, updated_at, event_sequence)
		VALUES ($1, $2, $3, $4, 'edge-01', 'edge CA', '17:02', 'cert',
		        ARRAY['edge.example.test'], ARRAY[]::text[], 'same-key-digest',
		        'attestation-cert', 'active', now(), now() + interval '1 day',
		        NULL, '', now(), now(), 2)`, tenantA, delegationID, segmentID, caID); err != nil {
		t.Fatal(err)
	}

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var providers []string
	if err := pool.QueryRow(ctx, `SELECT allowed_key_providers FROM edge_segment_policies WHERE tenant_id=$1 AND segment_id=$2`,
		tenantA, segmentID).Scan(&providers); err != nil {
		t.Fatal(err)
	}
	if len(providers) != 1 || providers[0] != "tpm2" {
		t.Fatalf("legacy provider policy = %v, want TPM2-only", providers)
	}
	var csrDigest, provider, storage, assurance string
	var exportable bool
	if err := pool.QueryRow(ctx, `
		SELECT csr_key_sha256, key_provider, key_storage, key_exportable, custody_assurance
		  FROM edge_delegations WHERE tenant_id=$1 AND id=$2`, tenantA, delegationID).
		Scan(&csrDigest, &provider, &storage, &exportable, &assurance); err != nil {
		t.Fatal(err)
	}
	if csrDigest != "same-key-digest" || provider != "tpm2" || storage != "device_bound" || exportable || assurance != "hardware_key_attested" {
		t.Fatalf("legacy custody = digest:%q provider:%q storage:%q exportable:%t assurance:%q", csrDigest, provider, storage, exportable, assurance)
	}
	if _, err := pool.Exec(ctx, `UPDATE edge_delegations SET key_provider='software' WHERE tenant_id=$1 AND id=$2`, tenantA, delegationID); err == nil {
		t.Fatal("0172 accepted a half-updated software claim with device-bound/non-exportable TPM evidence")
	}
	if _, err := pool.Exec(ctx, `
		UPDATE edge_delegations
		   SET key_provider='software', key_storage='file', key_exportable=true,
		       custody_assurance='host_attested_software_exception'
		 WHERE tenant_id=$1 AND id=$2`, tenantA, delegationID); err != nil {
		t.Fatalf("0172 refused the one explicit software custody tuple: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE edge_delegations SET key_storage='somewhere' WHERE tenant_id=$1 AND id=$2`, tenantA, delegationID); err == nil {
		t.Fatal("0172 accepted an unknown edge key storage locus")
	}
}

func TestMigration0167PreservesLegacyIncidentRowsAndAddsFailClosedPlanDefaultsAUD41(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 167)
	if target.noTx || target.name != "0167_incident_h2_plans.sql" {
		t.Fatalf("migration 0167 classification = name:%q no_tx:%t, want transactional incident-plan migration", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh 0167 content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	for index, tenantID := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO incident_fleet_reissuance_runs
			       (id, tenant_id, issuer_id, status, phase, reason, batch_size,
			        next_batch_index, connector, target, graph_impact,
			        affected_identity_ids, batches, health_gates, rollback_refs,
			        idempotency_key, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, 'running', 'legacy_canary', $4, 1, 1,
			        'legacy', 'edge', '{"affected":1}'::jsonb, ARRAY[$5],
			        '[{"index":1,"status":"planned"}]'::jsonb,
			        '[{"name":"replacement deployment","status":"not_evaluated"}]'::jsonb,
			        ARRAY['restore:edge'], $6, 'pre-0167-operator',
			        '2026-08-12T00:00:00Z', '2026-08-12T00:01:00Z')`,
			uuid(tenantID, 16700+index), tenantID, uuid(tenantID, 16710+index),
			fmt.Sprintf("legacy incident %d", index), uuid(tenantID, 16720+index),
			fmt.Sprintf("legacy-incident-%d", index)); err != nil {
			t.Fatalf("seed pre-0167 incident row %d: %v", index, err)
		}
	}
	const stable = `
		SELECT id::text, tenant_id::text, issuer_id::text, status, phase, reason,
		       batch_size::text, next_batch_index::text, connector, target,
		       graph_impact::text, affected_identity_ids::text, batches::text,
		       health_gates::text, rollback_refs::text, idempotency_key,
		       created_by, created_at::text, updated_at::text
		  FROM incident_fleet_reissuance_runs
		 ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 2 || afterCount != beforeCount || beforeChecksum != afterChecksum {
		t.Fatalf("0167 changed legacy incident evidence: before=%d/%s after=%d/%s",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var defaultsOK bool
	if err := pool.QueryRow(ctx, `
		SELECT bool_and(migration_run_id = '' AND replacement_authority_id = '' AND
		       mode = 'legacy' AND plan_digest = '' AND exact_trust_store_ids = '{}' AND
		       exact_trust_hosts = '{}' AND candidate_trust_store_ids = '{}' AND
		       candidate_trust_hosts = '{}')
		  FROM incident_fleet_reissuance_runs`).Scan(&defaultsOK); err != nil || !defaultsOK {
		t.Fatalf("0167 legacy defaults valid=%t err=%v", defaultsOK, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE incident_fleet_reissuance_runs SET mode = 'production_rehearsal'`); err == nil {
		t.Fatal("0167 accepted an unsupported incident mode")
	}
}

func TestMigration0164PreservesRunsAndFencesRelayExecutorsByTenantAUD28(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 164)
	if target.noTx || target.name != "0164_relay_discovery_execution.sql" {
		t.Fatalf("migration 0164 classification = name:%q no_tx:%t, want transactional relay binding migration", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh 0164 content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	type fixture struct {
		tenantID string
		sourceID string
		runID    string
		agentID  string
	}
	fixtures := []fixture{
		{tenantA, "16400000-0000-4000-8000-000000000001", "16400000-0000-4000-8000-000000000011", "16400000-0000-4000-8000-000000000021"},
		{tenantB, "16400000-0000-4000-8000-000000000002", "16400000-0000-4000-8000-000000000012", "16400000-0000-4000-8000-000000000022"},
	}
	for row, item := range fixtures {
		if _, err := pool.Exec(ctx, `
			INSERT INTO agents (id, tenant_id, name, status, version, roles, last_seen_at)
			VALUES ($1, $2, $3, 'active', 'pre-0164', ARRAY['network'], '2026-08-11T12:00:00Z')`,
			item.agentID, item.tenantID, fmt.Sprintf("relay-%d", row)); err != nil {
			t.Fatalf("seed pre-0164 agent %d: %v", row, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO discovery_sources (id, tenant_id, kind, name, config, created_at, updated_at)
			VALUES ($1, $2, 'network', $3, $4::jsonb, '2026-08-11T12:00:00Z', '2026-08-11T12:00:00Z')`,
			item.sourceID, item.tenantID, fmt.Sprintf("source-%d", row),
			fmt.Sprintf(`{"targets":["192.0.2.%d:443"],"segment":"dmz"}`, row+1)); err != nil {
			t.Fatalf("seed pre-0164 source %d: %v", row, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO discovery_runs
			       (id, tenant_id, source_id, status, dry_run, requested_by,
			        targets, discovered, failed, rejected, error, started_at, completed_at, created_at)
			VALUES ($1, $2, $3, 'succeeded', false, $4, 1, 1, 0, 0, '',
			        '2026-08-11T12:01:00Z', '2026-08-11T12:02:00Z', '2026-08-11T12:00:00Z')`,
			item.runID, item.tenantID, item.sourceID, fmt.Sprintf("operator-%d", row)); err != nil {
			t.Fatalf("seed pre-0164 run %d: %v", row, err)
		}
	}
	const stable = `
		SELECT id::text, tenant_id::text, source_id::text, status, dry_run::text,
		       requested_by, targets::text, discovered::text, failed::text,
		       rejected::text, error, started_at::text, completed_at::text, created_at::text
		  FROM discovery_runs
		 ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 2 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0164 changed existing discovery evidence: before=%d/%s after=%d/%s",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	var badDefaults int
	if err := pool.QueryRow(ctx, `
		SELECT count(*)
		  FROM discovery_runs
		 WHERE execution <> 'control_plane' OR segment <> '' OR required_agent_role <> ''
		    OR required_agent_id IS NOT NULL OR executed_by_agent_id IS NOT NULL OR blocked <> 0`).Scan(&badDefaults); err != nil {
		t.Fatalf("read post-0164 defaults: %v", err)
	}
	if badDefaults != 0 {
		t.Fatalf("0164 gave %d legacy runs relay authority or invented terminal provenance", badDefaults)
	}
	if _, err := pool.Exec(ctx, `UPDATE discovery_runs SET execution = 'socket_magic'`); err == nil {
		t.Fatal("0164 accepted an unknown execution boundary")
	}
	if _, err := pool.Exec(ctx, `UPDATE discovery_runs SET blocked = -1`); err == nil {
		t.Fatal("0164 accepted a negative blocked-target count")
	}
	if _, err := pool.Exec(ctx, `
		UPDATE discovery_runs SET required_agent_id = $1 WHERE tenant_id = $2`,
		fixtures[1].agentID, fixtures[0].tenantID); err == nil {
		t.Fatal("0164 allowed a tenant-A run to bind tenant B's relay")
	}
}

// seededContentColumns is the EXPLICIT, version-stable column projection used to
// checksum each seeded table. It deliberately names only the columns that exist at
// contentPrefixVersion, so a later additive ADD COLUMN (e.g. outbox.worker_id at
// 0032, certificates.issuance_idempotency_key at 0036) does NOT change the checksum:
// the test asserts the SEEDED content is preserved byte-for-byte across the upgrade,
// while still exercising the ALTER against populated rows. The ORDER BY makes the
// aggregate deterministic.
var seededContentColumns = map[string]struct {
	cols    string
	orderBy string
}{
	"owners":           {cols: "id::text, tenant_id::text, kind, name, email", orderBy: "id"},
	"certificates":     {cols: "id::text, tenant_id::text, COALESCE(owner_id::text,''), subject, array_to_string(sans, ','), fingerprint", orderBy: "id"},
	"ssh_keys":         {cols: "id::text, tenant_id::text, fingerprint, comment, location", orderBy: "id"},
	"secret_store":     {cols: "tenant_id::text, name, encode(sealed,'hex'), version", orderBy: "tenant_id, name"},
	"credentials":      {cols: "id::text, tenant_id::text, scope, ref, name, encode(sealed,'hex')", orderBy: "id"},
	"outbox":           {cols: "tenant_id::text, destination, encode(payload,'hex'), idempotency_key, status", orderBy: "id"},
	"idempotency_keys": {cols: "tenant_id::text, key, status, encode(COALESCE(result,''::bytea),'hex')", orderBy: "tenant_id, key"},
}

// TestMigrationsPreserveSeededContent is the SCHEMA-003 acceptance: existing
// migration tests cover ordering, locking, and online-DDL form, but NOT that
// populated before/after data CONTENT survives an upgrade. This test migrates a
// fresh database to a historical prefix, seeds representative multi-tenant rows
// across the read model, independent state, sealed-secret blobs, the outbox, and
// the idempotency ledger, captures per-table row counts AND deterministic content
// checksums, applies the REMAINING migrations (additive ALTERs over the now-
// populated certificates/outbox plus a CONCURRENTLY-built index), and asserts every
// seeded row count and content checksum is unchanged — i.e. no migration silently
// rewrote, dropped, or duplicated live tenant data, and a new column's default did
// not disturb existing values.
//
// It needs real embedded PostgreSQL (advisory locks, RLS, CONCURRENTLY). In a
// sandbox that cannot start embedded PostgreSQL it is skipped by the package's
// TestMain bootstrap, but it executes in CI.
func TestMigrationsPreserveSeededContent(t *testing.T) {
	ctx := context.Background()
	all := orderedMigrationFiles(t)
	var prefix, remaining []migrationFile
	for _, m := range all {
		if m.version <= contentPrefixVersion {
			prefix = append(prefix, m)
		} else {
			remaining = append(remaining, m)
		}
	}
	if len(prefix) == 0 || len(remaining) == 0 {
		t.Fatalf("expected a non-empty prefix and remaining set (prefix=%d remaining=%d)", len(prefix), len(remaining))
	}

	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)

	// 1) Apply the historical prefix.
	applyMigrationFiles(t, ctx, pool, prefix)

	// 2) Seed representative multi-tenant rows.
	seedMigrationContent(t, ctx, pool, tenantA)
	seedMigrationContent(t, ctx, pool, tenantB)

	// 3) Capture counts + content checksums BEFORE the remaining migrations.
	before := captureSeededContent(t, ctx, pool)
	for table, snap := range before {
		if snap.count == 0 {
			t.Fatalf("precondition: %s should have seeded rows before the upgrade", table)
		}
	}

	// 4) Apply the remaining migrations over the populated tables.
	applyMigrationFiles(t, ctx, pool, remaining)

	// 5) Capture AFTER and diff.
	after := captureSeededContent(t, ctx, pool)
	for table, b := range before {
		a, ok := after[table]
		if !ok {
			t.Errorf("%s vanished after the remaining migrations", table)
			continue
		}
		if a.count != b.count {
			t.Errorf("%s row count changed across migration: before=%d after=%d (data lost or duplicated)", table, b.count, a.count)
		}
		if a.checksum != b.checksum {
			t.Errorf("%s seeded content changed across migration: before=%s after=%s (a migration rewrote live data)", table, b.checksum, a.checksum)
		}
	}

	// 6) Additive columns must exist and carry their declared defaults on the
	// pre-existing rows (the ALTER applied to populated tables, not just empty ones).
	assertColumnDefault(t, ctx, pool, "outbox", "worker_id", "") // nullable add — NULL is fine, just must exist
	assertColumnDefault(t, ctx, pool, "outbox", "effect_lane", "")
	assertColumnDefault(t, ctx, pool, "remediation_playbook_runs", "request_binding", "")
	assertColumnDefault(t, ctx, pool, "remediation_playbook_runs", "initial_response", "")
	assertColumnDefault(t, ctx, pool, "remediation_playbook_runs", "terminal_reason", "")
	assertColumnDefault(t, ctx, pool, "certificates", "issuance_idempotency_key", "")
	assertColumnDefault(t, ctx, pool, "certificates", "issuance_request_binding", "")
	assertColumnDefault(t, ctx, pool, "certificates", "certificate_pem", "")
	assertColumnDefault(t, ctx, pool, "certificates", "issuance_response", "")
}

func TestMigration0157BuildsSchedulerScanIndexWithoutChangingPopulatedRows(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 157)
	if !target.noTx || target.name != "0157_secret_rotation_schedule_scan_index_no_transaction.sql" {
		t.Fatalf("migration 0157 classification = name:%q no_tx:%t, want the scheduler no-transaction index migration", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh 0157 content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	for index, tenantID := range []string{tenantA, tenantB} {
		for row := 1; row <= 3; row++ {
			id := fmt.Sprintf("15700000-0000-4000-800%d-%012d", index, row)
			if _, err := pool.Exec(ctx, `
				INSERT INTO secret_rotation_schedules
				       (id, tenant_id, name, provider, secret_key, old_ref,
				        interval_seconds, enabled, next_run_at, created_at, updated_at)
				VALUES ($1, $2, $3, 'connector:ci', $4, 'version:1', 3600,
				        $5, '2026-08-11T12:00:00Z',
				        '2026-08-11T11:00:00Z', '2026-08-11T11:00:00Z')`,
				id, tenantID, fmt.Sprintf("scan-index-%d-%d", index, row),
				fmt.Sprintf("rotation/index/%d/%d", index, row), row%2 == 1); err != nil {
				t.Fatalf("seed pre-0157 schedule %s: %v", id, err)
			}
		}
	}
	stable := `
		SELECT tenant_id::text, id::text, name, provider, secret_key, old_ref,
		       interval_seconds::text, enabled::text, next_run_at::text,
		       created_at::text, updated_at::text
		  FROM secret_rotation_schedules
		 ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 6 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0157 changed populated schedule content: before=%d/%s after=%d/%s", beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	assertIndexReady(t, ctx, pool, "secret_rotation_schedules_tenant_scan_idx")
	var definition string
	if err := pool.QueryRow(ctx,
		`SELECT pg_get_indexdef(indexrelid)
		   FROM pg_index
		  WHERE indexrelid = 'secret_rotation_schedules_tenant_scan_idx'::regclass`).Scan(&definition); err != nil {
		t.Fatalf("read 0157 scheduler index definition: %v", err)
	}
	normalizedDefinition := strings.ToLower(strings.Join(strings.Fields(definition), " "))
	if !strings.Contains(normalizedDefinition, "(tenant_id, id, next_run_at)") ||
		!strings.Contains(normalizedDefinition, "where enabled") {
		t.Fatalf("0157 scheduler index definition = %q, want UUID-ring order with enabled predicate", definition)
	}
}

func TestMigration0163BuildsTenantEffectiveLaneProcessingIndexWithoutChangingRowsAUD110(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 163)
	if !target.noTx || target.name != "0163_outbox_tenant_effective_lane_capacity.sql" {
		t.Fatalf("migration 0163 classification = name:%q no_tx:%t, want the tenant-lane no-transaction index migration", target.name, target.noTx)
	}
	assertMigrationUsesConcurrentIndex(t, 163,
		"CREATE INDEX CONCURRENTLY outbox_tenant_effective_lane_processing_idx")
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh 0163 content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	type fixture struct {
		tenantID string
		lane     string
		status   string
	}
	for row, item := range []fixture{
		{tenantID: tenantA, lane: "connector.deploy:shared", status: "processing"},
		{tenantID: tenantB, lane: "connector.deploy:shared", status: "processing"},
		{tenantID: tenantA, lane: "", status: "pending"},
		{tenantID: tenantB, lane: "", status: "pending"},
	} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO outbox
			       (tenant_id, destination, effect_lane, payload, idempotency_key,
			        status, attempts, next_attempt_at, created_at, worker_id, lease_until)
			VALUES ($1, 'connector.deploy', $2, $3, $4, $5, $6,
			        '2026-08-11T12:00:00Z'::timestamptz,
			        '2026-08-11T11:59:00Z'::timestamptz,
			        CASE WHEN $5 = 'processing' THEN 'aud110-worker' END,
			        CASE WHEN $5 = 'processing' THEN '2026-08-11T12:05:00Z'::timestamptz END)`,
			item.tenantID, item.lane, []byte(fmt.Sprintf("aud110-payload-%d", row)),
			fmt.Sprintf("aud110-migration-%d", row), item.status, row+1); err != nil {
			t.Fatalf("seed pre-0163 outbox row %d: %v", row, err)
		}
	}
	stable := `
		SELECT id::text, tenant_id::text, destination, effect_lane,
		       encode(payload, 'hex'), idempotency_key, status, attempts::text,
		       next_attempt_at::text, created_at::text, COALESCE(worker_id, ''),
		       COALESCE(lease_until::text, '')
		  FROM outbox
		 ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 4 || afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0163 changed populated outbox content: before=%d/%s after=%d/%s",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}

	assertIndexReady(t, ctx, pool, "outbox_tenant_effective_lane_processing_idx")
	assertIndexReady(t, ctx, pool, "outbox_effect_lane_processing_idx")
	var definition string
	if err := pool.QueryRow(ctx,
		`SELECT pg_get_indexdef(indexrelid)
		   FROM pg_index
		  WHERE indexrelid = 'outbox_tenant_effective_lane_processing_idx'::regclass`).Scan(&definition); err != nil {
		t.Fatalf("read 0163 tenant-lane index definition: %v", err)
	}
	normalizedDefinition := strings.ToLower(strings.Join(strings.Fields(definition), " "))
	for _, fragment := range []string{
		"tenant_id", "coalesce(nullif(effect_lane", "destination", "lease_until", "status = 'processing'",
	} {
		if !strings.Contains(normalizedDefinition, fragment) {
			t.Fatalf("0163 tenant-lane index definition = %q, missing %q", definition, fragment)
		}
	}
}

// 0543 binds a cluster to its controller agent only where history is
// unambiguous: one agent reported the cluster and that agent reported no other
// cluster. Everything else stays unbound so the next authenticated report binds.
func testMigration0543KubernetesClusterControllersBackfillOnlyUnambiguousBindings(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 543)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect pre-0543 database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	cluster := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	const agentOne, agentTwo, agentThree, agentFour = "54300000-0000-4000-8000-000000000001", "54300000-0000-4000-8000-000000000002",
		"54300000-0000-4000-8000-000000000003", "54300000-0000-4000-8000-000000000004"
	for _, row := range []struct{ tenant, agent, cluster, capability string }{
		{tenantA, agentOne, cluster("1"), "trust-bundles"},                 // unambiguous
		{tenantA, agentOne, cluster("1"), "certificate-signing-requests"},  // same pair, second capability
		{tenantA, agentTwo, cluster("2"), "trust-bundles"},                 // agent also reported cluster 3
		{tenantA, agentTwo, cluster("3"), "trust-bundles"},                 // so neither binds
		{tenantA, agentThree, cluster("4"), "trust-bundles"},               // cluster 4 had two controllers
		{tenantA, agentFour, cluster("4"), "certificate-signing-requests"}, // so it stays unbound
		{tenantB, agentOne, cluster("1"), "trust-bundles"},                 // same ids in another tenant bind independently
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO kubernetes_controller_posture
			(tenant_id, controller_id, cluster_id, capability, report_id, reconcile_complete, failure_code,
			 reconcile_interval_seconds, resources, reported_at, event_sequence)
			VALUES ($1, $2, $3, $4, gen_random_uuid(), true, '', 30, '[]'::jsonb, now(), 7)`,
			row.tenant, row.agent, row.cluster, row.capability); err != nil {
			t.Fatalf("seed pre-0543 posture: %v", err)
		}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	rows, err := pool.Query(ctx, `SELECT tenant_id::text, cluster_id, agent_id FROM kubernetes_cluster_controllers ORDER BY tenant_id, cluster_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var tenant, clusterID, agent string
		if err := rows.Scan(&tenant, &clusterID, &agent); err != nil {
			t.Fatal(err)
		}
		got = append(got, tenant+" "+clusterID[:10]+" "+agent)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{tenantA + " sha256:111 " + agentOne, tenantB + " sha256:111 " + agentOne}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("0543 backfilled bindings = %v, want only the unambiguous %v", got, want)
	}
}

// 0544 binds SPIRE upstream JWT keys to a trust domain. Keys published before
// it cannot be attributed to one, so they keep an empty trust domain, stay
// unrevoked, and every other column is unchanged; the store serves none of
// them until they are published again under an approval.
func testMigration0544SPIFFEUpstreamJWTKeysStartUnattributedAndUnserved(t *testing.T) {
	const stable = `SELECT tenant_id::text, key_id, encode(public_key_der,'hex'), COALESCE(expires_at::text,''),
		tainted::text, published_by, published_at::text, updated_at::text, event_sequence::text
		FROM spiffe_upstream_jwt_keys ORDER BY tenant_id, key_id`
	runPopulatedDefaultMigrationHarness(t, 544, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO spiffe_upstream_jwt_keys
					(tenant_id, key_id, public_key_der, expires_at, published_by, published_at, updated_at, event_sequence)
					VALUES ($1, $2, $3, NULL, 'dev-spire', '2026-11-01T00:00:00Z'::timestamptz,
					        '2026-11-01T00:00:00Z'::timestamptz, $4)`,
					tenantID, fmt.Sprintf("pre-0544-key-%d", index), []byte{0x30, byte(index + 1)}, index+1); err != nil {
					t.Fatalf("seed pre-0544 JWT key: %v", err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unbound, unrevoked bool
			if err := pool.QueryRow(ctx, `SELECT count(*),
				bool_and(trust_domain = '' AND ca_id = '' AND approval_id = ''),
				bool_and(revoked_at IS NULL AND revoked_by = '' AND revoke_reason = '')
				FROM spiffe_upstream_jwt_keys`).Scan(&rows, &unbound, &unrevoked); err != nil {
				t.Fatalf("inspect 0544 defaults: %v", err)
			}
			if rows != want || !unbound || !unrevoked {
				t.Fatalf("0544 defaults: rows=%d/%d unattributed=%t unrevoked=%t", rows, want, unbound, unrevoked)
			}
		})
}

func testMigration0539DiscoverySourcesStartWithoutPreparationAuthority(t *testing.T) {
	const stable = `SELECT id::text, tenant_id::text, kind, name, config::text, created_at::text, updated_at::text
		FROM discovery_sources ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 539, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO discovery_sources
					(id, tenant_id, kind, name, config, created_at, updated_at)
					VALUES ($1, $2, 'ct_log', $3, '{"url":"https://ct.example.test"}'::jsonb,
					        '2026-11-01T00:00:00Z'::timestamptz, '2026-11-01T00:00:00Z'::timestamptz)`,
					fmt.Sprintf("53900000-0000-4000-8000-%012d", index+1), tenantID,
					fmt.Sprintf("source-%d", index+1)); err != nil {
					t.Fatalf("seed pre-0539 discovery source: %v", err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows, authorized int
			if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE preparation_authorized)
				FROM discovery_sources`).Scan(&rows, &authorized); err != nil || rows != want || authorized != 0 {
				t.Fatalf("0539 historical discovery source authority: rows=%d authorized=%d want=%d err=%v", rows, authorized, want, err)
			}
		},
	)
}

func testMigration0527MemberRecoveryStateStartsClear(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 527)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect pre-0527 database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	cases := []struct {
		name, insert, stable string
	}{
		{"upsert", `INSERT INTO tenant_member_upsert_commands
			(tenant_id, subject_ref, event_id, event_time, event_schema_version, event_payload, payload_sha256)
			VALUES ($1, $2, $3, now(), 1, convert_to('{}', 'UTF8'), $4),
			       ($5, $6, $7, now(), 1, convert_to('{}', 'UTF8'), $8)`,
			`SELECT tenant_id::text, subject_ref::text, event_id::text, encode(event_payload, 'hex'),
			        payload_sha256::text, status FROM tenant_member_upsert_commands ORDER BY tenant_id`},
		{"offboard", `INSERT INTO tenant_member_offboard_commands
			(tenant_id, subject_ref, event_id, event_time, event_schema_version, event_payload, payload_sha256)
			VALUES ($1, $2, $3, now(), 1, convert_to('{}', 'UTF8'), $4),
			       ($5, $6, $7, now(), 1, convert_to('{}', 'UTF8'), $8)`,
			`SELECT tenant_id::text, subject_ref::text, event_id::text, encode(event_payload, 'hex'),
			        payload_sha256::text, status FROM tenant_member_offboard_commands ORDER BY tenant_id`},
	}
	type contentDigest struct {
		count  int
		digest string
	}
	before := make(map[string]contentDigest, len(cases))
	for _, tc := range cases {
		if _, err := pool.Exec(ctx, tc.insert,
			tenantA, strings.Repeat("a", 64), "52700000-0000-4000-8000-000000000001", strings.Repeat("a", 64),
			tenantB, strings.Repeat("b", 64), "52700000-0000-4000-8000-000000000002", strings.Repeat("b", 64),
		); err != nil {
			t.Fatalf("seed pre-0527 %s commands: %v", tc.name, err)
		}
		beforeCount, beforeDigest := checksumQuery(t, ctx, pool, tc.stable)
		if beforeCount != 2 {
			t.Fatalf("pre-0527 %s rows=%d, want 2", tc.name, beforeCount)
		}
		before[tc.name] = contentDigest{beforeCount, beforeDigest}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	for _, tc := range cases {
		afterCount, afterDigest := checksumQuery(t, ctx, pool, tc.stable)
		if afterCount != before[tc.name].count || afterDigest != before[tc.name].digest {
			t.Fatalf("0527 changed existing %s command evidence", tc.name)
		}
	}
	for _, query := range []string{
		`SELECT count(*) FROM tenant_member_upsert_commands WHERE recovery_blocked_reason = ''`,
		`SELECT count(*) FROM tenant_member_offboard_commands WHERE recovery_blocked_reason = ''`,
	} {
		var clear int
		if err := pool.QueryRow(ctx, query).Scan(&clear); err != nil || clear != 2 {
			t.Fatalf("0527 recovery state clear rows=%d, err=%v", clear, err)
		}
	}
}

// TestMigrationDataContentBackfills checks each SCHEMA-002 value change on populated tenants at the exact N-1 -> N boundary.
func TestMigrationDataContentBackfills(t *testing.T) {
	t.Run("0647_secret_rotation_value_form", testMigration0647AcceptsNoChangeOfForm)
	t.Run("0643_outbox_outage_attempts", testMigration0643CountsNoEarlierOutage)
	t.Run("0636_expiry_interim", testMigration0636RetainsExpiryRouting)
	t.Run("0624_pam_personal_sessions_require_opt_in", testMigration0624PAMPersonalSessionsRequireOptIn)
	t.Run("0617_application_backends_start_unreviewed", testMigration0617ApplicationBackendsStartUnreviewed)
	t.Run("0609_switching_wave_authority", TestMigration0609PreservesHistoricalWaveAuthority)
	t.Run("0593_local_credential_sources", testMigration0593LocalCredentialSources)
	t.Run("0595_setup_issuer_selection", testMigration0595SetupIssuerSelection)
	t.Run("0599_administrator_invitations", testMigration0599AdministratorInvitations)
	t.Run("0598_local_passkey_accounts", testMigration0598LocalPasskeyAccounts)
	t.Run("0597_passkey_challenges", testMigration0597PasskeyChallenges)
	t.Run("0596_tenant_local_signin_policy", testMigration0596LocalSigninPolicy)
	t.Run("0590_local_credentials_keep_their_hash_and_setup_secrets_start_as_setup", testMigration0590LocalCredentialsKeepTheirHash)
	t.Run("0548_discovery_sources_start_without_a_configurer", testMigration0548DiscoverySourcesStartWithoutAConfigurer)
	t.Run("0547_mdm_poll_schedules_start_without_a_configurer", testMigration0547MDMPollSchedulesStartWithoutAConfigurer)
	t.Run("0546_adcs_posture_rows_start_without_a_source", testMigration0546ADCSPostureRowsStartWithoutASource)
	t.Run("0545_attester_trust_sources_start_at_sequence_zero", testMigration0545AttesterTrustSourcesStartAtSequenceZero)
	t.Run("0544_spiffe_upstream_jwt_keys_start_unattributed_and_unserved", testMigration0544SPIFFEUpstreamJWTKeysStartUnattributedAndUnserved)
	t.Run("0543_kubernetes_cluster_controllers_backfill_only_unambiguous_bindings", testMigration0543KubernetesClusterControllersBackfillOnlyUnambiguousBindings)
	t.Run("0539_discovery_sources_start_without_preparation_authority", testMigration0539DiscoverySourcesStartWithoutPreparationAuthority)
	t.Run("0527_member_recovery_state_starts_clear", testMigration0527MemberRecoveryStateStartsClear)
	t.Run("0518_external_observer_configurer_starts_unknown", testMigration0518ExternalObserverConfigurerStartsUnknown)
	t.Run("0517_ticket_intake_configurer_starts_unknown", testMigration0517TicketIntakeConfigurerStartsUnknown)
	t.Run("0516_deployment_target_configurers_start_unknown", testMigration0516DeploymentTargetConfigurersStartUnknown)
	t.Run("0515_held_external_ca_profile_starts_unknown", testMigration0515HeldExternalCAProfileStartsUnknown)
	t.Run("0511_legacy_attester_trust_requires_admin_review", testMigration0511LegacyAttesterTrustRequiresAdminReview)
	t.Run("0509_dns01_private_egress_starts_unadmitted", testMigration0509DNS01PrivateEgressStartsUnadmitted)
	t.Run("0508_provider_operator_revision_starts_unknown", testMigration0508ProviderOperatorRevisionStartsUnknown)
	t.Run("0507_recording_headers_start_empty", testMigration0507RecordingHeadersStartEmpty)
	t.Run("0506_switching_private_watch_starts_unattributed", testMigration0506SwitchingPrivateWatchStartsUnattributed)
	t.Run("0505_notification_channels_start_unattributed", testMigration0505NotificationChannelsStartUnattributed)
	t.Run("0504_ticket_intake_source_starts_unattributed", testMigration0504TicketIntakeSourceStartsUnattributed)
	t.Run("0554_api_token_minted_via_starts_empty", testMigration0554APITokenMintedViaStartsEmpty)
	t.Run("0558_agent_certificate_binding_parent_starts_empty", testMigration0558AgentCertificateBindingParentStartsEmpty)
	t.Run("0559_provider_breakglass_approver_email_starts_empty", testMigration0559ProviderBreakglassApproverEmailStartsEmpty)
	t.Run("0560_browser_session_saml_session_index_starts_empty", testMigration0560BrowserSessionSAMLSessionIndexStartsEmpty)
	t.Run("0561_workload_attester_max_age_starts_unlimited", testMigration0561WorkloadAttesterMaxAgeStartsUnlimited)
	t.Run("0565_notification_channel_endpoint_starts_clear", testMigration0565NotificationChannelEndpointStartsClear)
	t.Run("0563_attester_trust_commands_start_without_tombstone", testMigration0563AttesterTrustCommandsStartWithoutTombstone)
	t.Run("0562_provider_breakglass_grants_start_without_recorded_policy", testMigration0562ProviderBreakglassGrantsStartWithoutRecordedPolicy)
	t.Run("0569_existing_tenants_keep_unkeyed_privacy_references", testMigration0569ExistingTenantsKeepUnkeyedPrivacyReferences)
	t.Run("0571_usage_windows_start_without_replica", testMigration0571UsageWindowsStartWithoutReplica)
	t.Run("0589_install_claims_start_without_a_claim_digest", testMigration0589InstallClaimsStartWithoutAClaimDigest)
	t.Run("0574_federation_peers_start_without_tenant_holds", testMigration0574FederationPeersStartWithoutTenantHolds)
	t.Run("0500_api_token_minter_starts_unattributed", testMigration0500APITokenMinterStartsUnattributed)
	t.Run("0286_ca_release_schema_preserves_v2", testMigration0286RetainsCACeremonyEffectSchema)
	t.Run("0586_ca_release_schema_admits_v4", testMigration0586AdmitsReferenceReleaseSchema)
	t.Run("0283_ca_signer_claims_existing_authorities", testMigration0283ClaimsExistingCASignerHandles)
	t.Run("0272_browser_oidc_binding_starts_unclaimed", testMigration0272BrowserOIDCBindingStartsUnclaimed)
	t.Run("0268_tenant_member_sequence_starts_unclaimed", testMigration0268TenantMemberSequenceStartsUnclaimed)
	t.Run("0267_machine_auth_method_sequence_starts_unclaimed", testMigration0267MachineAuthMethodSequenceStartsUnclaimed)
	t.Run("0265_discovery_schedule_control_starts_unclaimed", testMigration0265DiscoveryScheduleControlStartsUnclaimed)
	t.Run("0258_secret_schedule_control_starts_unclaimed", testMigration0258SecretScheduleControlStartsUnclaimed)
	t.Run("0250_managed_key_custody_starts_unproven", testMigration0250ManagedKeyCustodyStartsUnproven)
	t.Run("0251_managed_key_deletion_pending_preserves_history", testMigration0251ManagedKeyDeletionPendingPreservesHistory)
	t.Run("0254_pam_revocation_failure_starts_unknown", testMigration0254PAMRevocationFailureStartsUnknown)
	t.Run("0175_agent_revocation_cache_posture", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 175)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		for _, row := range []struct{ id, tenant, name string }{
			{"17500000-0000-4000-8000-000000000001", "11111111-1111-1111-1111-111111111111", "relay-a"},
			{"17500000-0000-4000-8000-000000000002", "22222222-2222-2222-2222-222222222222", "relay-b"},
		} {
			if _, err := pool.Exec(ctx, `
				INSERT INTO agents (id, tenant_id, name, status, version, last_seen_at)
				VALUES ($1, $2, $3, 'online', 'pre-0175', '2026-08-12T12:00:00Z')`,
				row.id, row.tenant, row.name); err != nil {
				t.Fatalf("seed pre-0175 agent %s: %v", row.name, err)
			}
		}
		const stableProjection = `
			SELECT id::text, tenant_id::text, name, status, version, last_seen_at::text
			  FROM agents
			 ORDER BY tenant_id, id`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stableProjection)
		applyMigrationFiles(t, ctx, pool, []migrationFile{target})
		afterCount, afterChecksum := checksumQuery(t, ctx, pool, stableProjection)
		if beforeCount != afterCount || beforeChecksum != afterChecksum {
			t.Fatalf("0175 disturbed existing agent evidence: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var unsafeDefaults int
		if err := pool.QueryRow(ctx, `
			SELECT count(*) FROM agents
			 WHERE revocation_caches <> '[]'::jsonb
			    OR revocation_caches_statement <> ''
			    OR octet_length(revocation_caches_signature) <> 0
			    OR revocation_caches_signer_fingerprint <> ''
			    OR revocation_caches_reported_at IS NOT NULL`).Scan(&unsafeDefaults); err != nil {
			t.Fatalf("read post-0175 defaults: %v", err)
		}
		if unsafeDefaults != 0 {
			t.Fatalf("%d legacy agents acquired fabricated revocation-cache evidence", unsafeDefaults)
		}
		if _, err := pool.Exec(ctx, `
			UPDATE agents SET revocation_caches_reported_at = now()
			 WHERE id = '17500000-0000-4000-8000-000000000001'`); err == nil {
			t.Fatal("0175 accepted a reported-at timestamp without signed evidence")
		}
	})

	t.Run("0194_lifecycle_rotation_legacy_binding", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 194)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		if _, err := pool.Exec(ctx, `
			INSERT INTO lifecycle_rotation_runs
			       (id, tenant_id, identity_id, status, trigger, predecessor_fingerprint,
			        idempotency_key, created_at, updated_at)
			VALUES ('10000000-0000-4000-8000-000000000194',
			        '11111111-1111-1111-1111-111111111111',
			        '10000000-0000-4000-8000-000000000195', 'running', 'scheduled',
			        'sha256:legacy', 'legacy:194', now(), now())`); err != nil {
			t.Fatalf("seed pre-0194 lifecycle row: %v", err)
		}
		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		var legacy bool
		if err := pool.QueryRow(ctx, `
			SELECT legacy_predecessor_binding
			  FROM lifecycle_rotation_runs
			 WHERE tenant_id = '11111111-1111-1111-1111-111111111111'
			   AND id = '10000000-0000-4000-8000-000000000194'`).Scan(&legacy); err != nil {
			t.Fatalf("read upgraded lifecycle marker: %v", err)
		}
		if !legacy {
			t.Fatal("0194 did not mark the existing lifecycle row for bounded replay compatibility")
		}

		if _, err := pool.Exec(ctx, `
			INSERT INTO lifecycle_rotation_runs
			       (id, tenant_id, identity_id, status, trigger, predecessor_fingerprint,
			        idempotency_key, created_at, updated_at)
			VALUES ('10000000-0000-4000-8000-000000000196',
			        '11111111-1111-1111-1111-111111111111',
			        '10000000-0000-4000-8000-000000000197', 'running', 'scheduled',
			        'sha256:new', 'new:194', now(), now())`); err != nil {
			t.Fatalf("seed post-0194 lifecycle row: %v", err)
		}
		var current bool
		if err := pool.QueryRow(ctx, `
			SELECT legacy_predecessor_binding
			  FROM lifecycle_rotation_runs
			 WHERE tenant_id = '11111111-1111-1111-1111-111111111111'
			   AND id = '10000000-0000-4000-8000-000000000196'`).Scan(&current); err != nil {
			t.Fatalf("read current lifecycle marker: %v", err)
		}
		if current {
			t.Fatal("0194 weakened predecessor binding for a new lifecycle row")
		}
	})

	t.Run("0153_secret_sync_target_order", testMigration0153SecretSyncTargetOrder)
	t.Run("0143_lifecycle_rotation_event_order", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 143)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		if _, err := pool.Exec(ctx, `
			INSERT INTO lifecycle_rotation_runs
			       (id, tenant_id, identity_id, outbox_id, status, trigger, reason,
			        predecessor_fingerprint, successor_fingerprint, rollback_ref,
			        error, idempotency_key, created_at, updated_at, completed_at)
			VALUES ('10000000-0000-4000-8000-000000000143',
			        '11111111-1111-1111-1111-111111111111',
			        '10000000-0000-4000-8000-000000000144', 143,
			        'succeeded', 'scheduled', 'legacy row', 'sha256:old',
			        'sha256:new', 'restore sha256:old', '', 'legacy:143',
			        '2026-08-10T12:00:00Z', '2026-08-10T12:01:00Z',
			        '2026-08-10T12:01:00Z')`); err != nil {
			t.Fatalf("seed pre-0143 lifecycle row: %v", err)
		}
		const stableProjection = `
			SELECT id::text, tenant_id::text, identity_id::text, outbox_id::text,
			       status, trigger, reason, predecessor_fingerprint,
			       successor_fingerprint, rollback_ref, error, idempotency_key,
			       created_at::text, updated_at::text, completed_at::text
			  FROM lifecycle_rotation_runs
			 ORDER BY tenant_id, id`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stableProjection)
		applyMigrationFiles(t, ctx, pool, []migrationFile{target})
		afterCount, afterChecksum := checksumQuery(t, ctx, pool, stableProjection)
		if beforeCount != afterCount || beforeChecksum != afterChecksum {
			t.Fatalf("0143 rewrote legacy lifecycle evidence: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var first, latest sql.NullInt64
		if err := pool.QueryRow(ctx, `
			SELECT first_event_sequence, latest_event_sequence
			  FROM lifecycle_rotation_runs
			 WHERE id = '10000000-0000-4000-8000-000000000143'`).Scan(&first, &latest); err != nil {
			t.Fatalf("read post-0143 sequence columns: %v", err)
		}
		if first.Valid || latest.Valid {
			t.Fatalf("legacy row sequence epoch = first:%v latest:%v, want NULL/NULL", first, latest)
		}
		if _, err := pool.Exec(ctx, `
			UPDATE lifecycle_rotation_runs
			   SET first_event_sequence = 144, latest_event_sequence = 143
			 WHERE id = '10000000-0000-4000-8000-000000000143'`); err == nil {
			t.Fatal("0143 accepted a latest event sequence before its first sequence")
		}
	})

	// 0202 adds observation freshness to findings that already exist: every
	// historical row must keep its exact identity and payload, and its first/last
	// seen must equal the discovery time it already recorded (seen once, never
	// re-observed, no projected event sequence yet).
	t.Run("0202_discovery_finding_observation_freshness", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 202)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedDiscoveryFindingBackfillContent(t, ctx, pool)
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, discoveryFindingStableProjectionSQL())
		if beforeCount == 0 {
			t.Fatal("precondition: migration 0202 needs existing discovery findings")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})
		afterCount, afterChecksum := checksumQuery(t, ctx, pool, discoveryFindingStableProjectionSQL())
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0202 changed existing discovery rows: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}
		var drifted int
		if err := pool.QueryRow(ctx, `
			SELECT count(*)
			  FROM discovery_findings
			 WHERE first_seen_at <> discovered_at
			    OR last_seen_at <> discovered_at
			    OR seen_count <> 1
			    OR projection_event_sequence <> 0`).Scan(&drifted); err != nil {
			t.Fatalf("read post-0202 freshness: %v", err)
		}
		if drifted != 0 {
			t.Fatalf("0202 left %d existing findings whose freshness does not equal their recorded discovery", drifted)
		}
	})

	// 0203 adds per-target outcomes to runs that already completed: their counts,
	// status and error text stay exactly as recorded and the outcome list starts
	// empty (older runs never carried one).
	t.Run("0203_discovery_run_target_results", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 203)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedDiscoveryFindingBackfillContent(t, ctx, pool)
		if _, err := pool.Exec(ctx, `
			UPDATE discovery_runs
			   SET status = 'partial', targets = 6, discovered = 5, failed = 1,
			       error = 'some relay discovery probes failed or were blocked',
			       completed_at = '2026-08-12T12:00:00Z'`); err != nil {
			t.Fatalf("seed pre-0203 completed runs: %v", err)
		}
		const stableRuns = `
			SELECT id::text, tenant_id::text, source_id::text, status, targets, discovered,
			       failed, rejected, blocked, error, completed_at::text
			  FROM discovery_runs
			 ORDER BY tenant_id, id`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stableRuns)
		if beforeCount == 0 {
			t.Fatal("precondition: migration 0203 needs existing discovery runs")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})
		afterCount, afterChecksum := checksumQuery(t, ctx, pool, stableRuns)
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0203 changed existing discovery runs: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}
		var withOutcomes int
		if err := pool.QueryRow(ctx, `
			SELECT count(*) FROM discovery_runs WHERE target_results <> '[]'::jsonb`).Scan(&withOutcomes); err != nil {
			t.Fatalf("read post-0203 outcomes: %v", err)
		}
		if withOutcomes != 0 {
			t.Fatalf("0203 manufactured per-target outcomes for %d historical runs", withOutcomes)
		}
	})

	t.Run("0140_discovery_finding_replay_identity", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 140)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedDiscoveryFindingBackfillContent(t, ctx, pool)
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, discoveryFindingStableProjectionSQL())
		if beforeCount == 0 {
			t.Fatal("precondition: migration 0140 needs existing discovery findings")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})
		afterCount, afterChecksum := checksumQuery(t, ctx, pool, discoveryFindingStableProjectionSQL())
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0140 changed existing discovery rows: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}
		var badAliases int
		if err := pool.QueryRow(ctx, `
			SELECT count(*)
			  FROM discovery_findings
			 WHERE cardinality(recorded_ids) <> 1 OR recorded_ids[1] <> id`).Scan(&badAliases); err != nil {
			t.Fatalf("read post-0140 aliases: %v", err)
		}
		if badAliases != 0 {
			t.Fatalf("0140 left %d existing findings without their exact payload-ID alias", badAliases)
		}
	})

	// 0098 adds the agent claim columns to the outbox — the busiest table in the
	// deployment, and one that is never empty in a running system. The property
	// that matters is not that the columns appear: it is that adding them leaves
	// every in-flight entry exactly as it was. An outbox row that was pending
	// before the migration must still be pending after it, with the same payload,
	// the same idempotency key and the same attempt count, and must land unclaimed
	// rather than looking like an agent has already taken it.
	t.Run("0098_outbox_agent_claims", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 98)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedOutboxClaimContent(t, ctx, pool)

		const entryProjection = `
			SELECT tenant_id::text, destination, encode(payload, 'hex'), idempotency_key,
			       status, attempts::text, coalesce(last_error, ''), delivered_at::text
			  FROM outbox
			 ORDER BY tenant_id, idempotency_key`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, entryProjection)
		if beforeCount == 0 {
			t.Fatal("precondition: the content case needs seeded outbox entries to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, entryProjection)
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0098 disturbed in-flight outbox entries: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var claimed, badAttempts int
		if err := pool.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE claimed_by_agent_id IS NOT NULL OR claim_expires_at IS NOT NULL OR claim_completed_at IS NOT NULL),
			       count(*) FILTER (WHERE claim_attempts <> 0)
			  FROM outbox`).Scan(&claimed, &badAttempts); err != nil {
			t.Fatalf("read post-0098 claim columns: %v", err)
		}
		if claimed != 0 {
			t.Errorf("%d pre-existing entries came out of the migration looking claimed; every one must be claimable", claimed)
		}
		if badAttempts != 0 {
			t.Errorf("%d pre-existing entries came out with a non-zero claim count; none of them has ever been claimed", badAttempts)
		}

		// The lease invariant has to hold from the first row: an agent id without
		// an expiry is a claim nothing can ever reclaim.
		if _, err := pool.Exec(ctx, `
			UPDATE outbox SET claimed_by_agent_id = gen_random_uuid() WHERE true`); err == nil {
			t.Error("0098 accepted a claim with no lease expiry; outbox_claim_lease_present must reject it")
		}
	})

	// 0100 attaches the capability grant to bootstrap tokens (epic A2). Two things
	// have to hold across it, and only one of them is about shape. A token minted
	// before the migration must come out with an EMPTY grant — a pre-existing token
	// that silently acquired the relay role would be a real escalation handed to
	// whoever holds it — and the rest of the row, above all its single-use state,
	// must be untouched.
	t.Run("0100_agent_bootstrap_token_roles", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 100)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedBootstrapTokenContent(t, ctx, pool)

		const tokenProjection = `
			SELECT tenant_id::text, token_hash, allowed_identity,
			       (used_at IS NOT NULL)::text, expires_at::text
			  FROM agent_bootstrap_tokens
			 ORDER BY tenant_id, token_hash`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, tokenProjection)
		if beforeCount == 0 {
			t.Fatal("precondition: the content case needs seeded bootstrap tokens to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, tokenProjection)
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0100 disturbed existing bootstrap tokens: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var granted int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM agent_bootstrap_tokens WHERE cardinality(granted_roles) > 0`).
			Scan(&granted); err != nil {
			t.Fatalf("read post-0100 grants: %v", err)
		}
		if granted != 0 {
			t.Errorf("%d pre-existing tokens came out of the migration carrying a capability grant; every one must come out ungranted", granted)
		}

		// The closed set is enforced by the database, not only by application
		// code: no repair script or psql session can leave a row carrying a role
		// the certificate stamper has no meaning for.
		if _, err := pool.Exec(ctx,
			`UPDATE agent_bootstrap_tokens SET granted_roles = ARRAY['admin']::text[] WHERE true`); err == nil {
			t.Error("0100 accepted an unknown agent role; agent_bootstrap_tokens_roles_known must reject it")
		}
	})

	// 0101 adds the fleet-view role projection. A pre-existing agent must come out
	// with NO roles rather than with host: the console shows an empty projection as
	// "not yet reported", and backfilling it to host would turn a gap in evidence
	// into a claim about an agent nobody has heard from.
	t.Run("0101_agent_roles", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 101)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedAgentRoleContent(t, ctx, pool)

		const agentProjection = `
			SELECT tenant_id::text, name, status, version, (last_seen_at IS NOT NULL)::text
			  FROM agents
			 ORDER BY tenant_id, name`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, agentProjection)
		if beforeCount == 0 {
			t.Fatal("precondition: the content case needs seeded agents to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, agentProjection)
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0101 disturbed existing agents: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var projected int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM agents WHERE cardinality(roles) > 0`).Scan(&projected); err != nil {
			t.Fatalf("read post-0101 roles: %v", err)
		}
		if projected != 0 {
			t.Errorf("%d pre-existing agents came out with a projected role; every one must read as not-yet-reported until it heartbeats", projected)
		}
	})

	// 0102 stamps the per-row agent-role demand onto the outbox (epic A3). Every
	// row enqueued before it exists must come out with the EMPTY demand — the
	// value that means "kind-level rules alone", which is precisely the rule those
	// rows were enqueued under. A backfill that guessed a role from the payload
	// would relocate committed work; a backfill to 'control_plane' would strand
	// claimable rows. Empty is the only honest answer, and the whole row must
	// otherwise survive byte-identical.
	t.Run("0102_outbox_required_agent_role", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 102)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedOutboxClaimContent(t, ctx, pool)

		const entryProjection = `
			SELECT tenant_id::text, destination, encode(payload, 'hex'), idempotency_key,
			       status, attempts::text, coalesce(last_error, ''), delivered_at::text
			  FROM outbox
			 ORDER BY tenant_id, idempotency_key`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, entryProjection)
		if beforeCount == 0 {
			t.Fatal("precondition: the content case needs seeded outbox entries to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, entryProjection)
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0102 disturbed in-flight outbox entries: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var demanded int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM outbox WHERE required_agent_role <> ''`).Scan(&demanded); err != nil {
			t.Fatalf("read post-0102 demands: %v", err)
		}
		if demanded != 0 {
			t.Errorf("%d pre-existing rows came out of the migration carrying a role demand; every one must come out with kind-level rules alone", demanded)
		}

		// The vocabulary is closed at the database: no repair script can stamp a
		// demand the claim path has no meaning for.
		if _, err := pool.Exec(ctx,
			`UPDATE outbox SET required_agent_role = 'admin' WHERE true`); err == nil {
			t.Error("0102 accepted an unknown role demand; outbox_required_agent_role_known must reject it")
		}
	})

	// 0105 adds the observed-template column that makes drift real (epic F2).
	// The property that matters is the one the DEFAULT encodes: an existing row
	// must come out with an EMPTY observation, not a fabricated one. The drift
	// path skips rows with no observation and re-baselines quietly on the next
	// sweep; a backfilled '{}' that looked like a real template would make every
	// flag read false and report the whole estate as newly dangerous, which is
	// the false alarm this epic exists to avoid producing.
	t.Run("0105_adcs_template_observed", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 105)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedADCSPostureContent(t, ctx, pool)

		const projection = `
			SELECT tenant_id::text, domain, template, worst_severity,
			       finding_count::text, findings::text
			  FROM adcs_template_posture
			 ORDER BY tenant_id, domain, template`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, projection)
		if beforeCount == 0 {
			t.Fatal("precondition: the content case needs seeded posture rows to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, projection)
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0105 disturbed existing posture rows: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var fabricated int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM adcs_template_posture WHERE observed_template <> '{}'::jsonb`).
			Scan(&fabricated); err != nil {
			t.Fatalf("read post-0105 observations: %v", err)
		}
		if fabricated != 0 {
			t.Errorf("%d pre-existing rows came out carrying a fabricated observation; every one must come out empty so the next sweep re-baselines instead of alarming", fabricated)
		}
	})

	// 0106 adds per-certificate key custody (epic B5). The property that matters
	// is what the DEFAULT encodes: every pre-existing certificate must come out
	// UNRECORDED. Backfilling any origin would be inventing an audit claim — the
	// whole point of recording custody per certificate is that it reflects what
	// the issuing code did, and nobody observed the issuance of a row that
	// predates the column. Unrecorded is the only honest value, and the console
	// renders it as unknown rather than as reassurance.
	// 0108 adds declared segments and per-certificate provenance (epic C3). The
	// property that matters is the same one 0106 protects, for a sharper
	// reason: provenance is a claim that something OBSERVED a certificate, and
	// a migration cannot observe anything. Every pre-existing row must come out
	// with no observation at all, because none was made — a default that
	// stamped "seen now" on the whole inventory would turn a migration into
	// evidence of a scan that never ran.
	t.Run("0108_discovery_segments_and_provenance", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 108)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedMigrationContent(t, ctx, pool, tenantA)
		seedMigrationContent(t, ctx, pool, tenantB)

		const projection = `
			SELECT tenant_id::text, subject, fingerprint
			  FROM certificates
			 ORDER BY tenant_id, fingerprint`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, projection)
		if beforeCount == 0 {
			t.Fatal("precondition: the content case needs seeded certificates to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, projection)
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0108 disturbed existing certificates: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var observed int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM certificates
			  WHERE observed_by <> '' OR observed_kind <> '' OR last_seen_at IS NOT NULL`).
			Scan(&observed); err != nil {
			t.Fatalf("read post-0108 provenance: %v", err)
		}
		if observed != 0 {
			t.Errorf("%d pre-existing certificates came out claiming an observation nobody made; "+
				"a migration cannot observe a certificate, and stamping one would make a stale "+
				"inventory read as freshly verified", observed)
		}

		// And the segment table starts empty: coverage must open at "nothing
		// declared", not at a fabricated segment nobody owns.
		var segments int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM discovery_segments`).Scan(&segments); err != nil {
			t.Fatalf("read post-0108 segments: %v", err)
		}
		if segments != 0 {
			t.Errorf("0108 invented %d declared segments", segments)
		}
	})

	// 0109 adds upstream-DV consent (epic B7). The property is consent, not
	// shape: every provider config that already exists was created so trstctl
	// could VERIFY a challenge somebody else published. None of them agreed
	// that trstctl may PUBLISH into that zone whenever an external CA asks. A
	// migration that defaulted the column true would grant that silently,
	// across every zone an operator ever gave us credentials for.
	// B3: existing agents must come out of 0114 as "never reported", NOT as
	// "reported that they are not serving". The two render identically under a
	// boolean and call for opposite responses — an upgrade versus a config
	// change — so the whole value of the three-state surface rests on the
	// migration leaving reported_at NULL rather than stamping a time.
	t.Run("0114_agent_workload_api_posture", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 114)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		for _, tenant := range []string{tenantA, tenantB} {
			if _, err := pool.Exec(ctx,
				`INSERT INTO agents (id, tenant_id, name, status, version, last_seen_at)
				 VALUES (gen_random_uuid(), $1, $2, 'active', '1.0.0', now())`,
				tenant, "host-"+tenant); err != nil {
				t.Fatalf("seed agent for %s: %v", tenant, err)
			}
		}

		var before int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM agents`).Scan(&before); err != nil {
			t.Fatalf("count seeded agents: %v", err)
		}
		if before == 0 {
			t.Fatal("precondition: the content case needs seeded agents to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		var after, reported, serving int
		if err := pool.QueryRow(ctx,
			`SELECT count(*),
			        count(*) FILTER (WHERE workload_api_reported_at IS NOT NULL),
			        count(*) FILTER (WHERE workload_api_served)
			   FROM agents`).Scan(&after, &reported, &serving); err != nil {
			t.Fatalf("read post-0114 agents: %v", err)
		}
		if after != before {
			t.Fatalf("0114 changed the agent count: %d before, %d after", before, after)
		}
		if reported != 0 {
			t.Errorf("%d existing agents came out of the migration claiming to have reported "+
				"Workload API state they never sent; the console would tell an operator to "+
				"change a flag on a host whose agent is simply too old to answer", reported)
		}
		if serving != 0 {
			t.Errorf("%d existing agents came out marked as serving a Workload API socket they "+
				"were never asked to serve", serving)
		}
	})

	t.Run("0170_agent_enrollment_proxy_topology", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 170)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)
		applyMigrationFiles(t, ctx, pool, prefix)
		if _, err := pool.Exec(ctx,
			`INSERT INTO agents (id, tenant_id, name, status, version, last_seen_at)
			 VALUES (gen_random_uuid(), $1, 'old-relay', 'active', '1.0.0', now())`, tenantA); err != nil {
			t.Fatalf("seed pre-0170 agent: %v", err)
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})
		var reported bool
		var serving bool
		var segment, publicURL string
		var healthy, unhealthy, unknown int
		if err := pool.QueryRow(ctx,
			`SELECT enrollment_proxy_reported_at IS NOT NULL, enrollment_proxy_serving,
			        enrollment_proxy_segment, enrollment_proxy_public_url,
			        enrollment_proxy_healthy_upstreams, enrollment_proxy_unhealthy_upstreams,
			        enrollment_proxy_unknown_upstreams
			   FROM agents WHERE tenant_id = $1`, tenantA).
			Scan(&reported, &serving, &segment, &publicURL, &healthy, &unhealthy, &unknown); err != nil {
			t.Fatalf("read post-0170 relay topology: %v", err)
		}
		if reported || serving || segment != "" || publicURL != "" || healthy != 0 || unhealthy != 0 || unknown != 0 {
			t.Fatalf("existing agent was fabricated into relay topology: reported=%v serving=%v segment=%q public=%q healthy=%d unhealthy=%d unknown=%d",
				reported, serving, segment, publicURL, healthy, unhealthy, unknown)
		}
		if _, err := pool.Exec(ctx,
			`UPDATE agents SET enrollment_proxy_forwarded = -1 WHERE tenant_id = $1`, tenantA); err == nil {
			t.Fatal("0170 accepted a negative relay evidence counter")
		}
	})

	t.Run("0109_acme_dns01_upstream_dv", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 109)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		for _, tenant := range []string{tenantA, tenantB} {
			if _, err := pool.Exec(ctx,
				`INSERT INTO acme_dns01_provider_configs
				     (id, tenant_id, name, provider, zone, credential_refs, config,
				      allowed_methods, allow_wildcards, created_at, updated_at)
				 VALUES (gen_random_uuid(), $1, $2, 'route53', 'example.test',
				         '{}'::jsonb, '{}'::jsonb, ARRAY['dns-01'], true, now(), now())`,
				tenant, "seeded-"+tenant); err != nil {
				t.Fatalf("seed provider config for %s: %v", tenant, err)
			}
		}

		var before int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM acme_dns01_provider_configs`).Scan(&before); err != nil {
			t.Fatalf("count seeded configs: %v", err)
		}
		if before == 0 {
			t.Fatal("precondition: the content case needs seeded provider configs to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		var after, consented int
		if err := pool.QueryRow(ctx,
			`SELECT count(*), count(*) FILTER (WHERE allow_upstream_dv)
			   FROM acme_dns01_provider_configs`).Scan(&after, &consented); err != nil {
			t.Fatalf("read post-0109 configs: %v", err)
		}
		if after != before {
			t.Fatalf("0109 changed the config count: %d before, %d after", before, after)
		}
		if consented != 0 {
			t.Errorf("%d existing provider configs came out consenting to upstream domain "+
				"validation nobody agreed to; a migration cannot grant permission to publish "+
				"into an operator's DNS zone on an external CA's behalf", consented)
		}
	})

	// 0110 adds the upstream authorization read model (epic B7). The property
	// is the same one 0108 protects for observation, sharpened: a migration
	// cannot invent validation history. The table's whole purpose is to say
	// when an identifier last actually PROVED control, and the tempting
	// convenience — backfill a row per provider config, or per certificate,
	// stamped "validated at migration time" — would manufacture exactly the
	// evidence an operator is meant to check. A deployment upgrading into this
	// table has never validated anything upstream, and must come out saying so.
	t.Run("0110_acme_upstream_authorizations", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 110)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		// Seed the things a backfill would be tempted to derive rows FROM:
		// existing provider configs, and existing certificates.
		for _, tenant := range []string{tenantA, tenantB} {
			if _, err := pool.Exec(ctx,
				`INSERT INTO acme_dns01_provider_configs
				     (id, tenant_id, name, provider, zone, credential_refs, config,
				      allowed_methods, allow_wildcards, allow_upstream_dv, created_at, updated_at)
				 VALUES (gen_random_uuid(), $1, $2, 'route53', 'example.test',
				         '{}'::jsonb, '{}'::jsonb, ARRAY['dns-01'], true, true, now(), now())`,
				tenant, "seeded-"+tenant); err != nil {
				t.Fatalf("seed provider config for %s: %v", tenant, err)
			}
			seedMigrationContent(t, ctx, pool, tenant)
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		var rows int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM acme_upstream_authorizations`).Scan(&rows); err != nil {
			t.Fatalf("read post-0110 authorizations: %v", err)
		}
		if rows != 0 {
			t.Errorf("%d authorization rows exist immediately after the migration; a schema "+
				"change cannot witness a domain-validation challenge, and a backfilled row "+
				"would report control this deployment has never proved", rows)
		}
	})

	t.Run("0106_certificate_key_custody", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 106)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedMigrationContent(t, ctx, pool, tenantA)
		seedMigrationContent(t, ctx, pool, tenantB)

		const projection = `
			SELECT tenant_id::text, subject, fingerprint
			  FROM certificates
			 ORDER BY tenant_id, fingerprint`
		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, projection)
		if beforeCount == 0 {
			t.Fatal("precondition: the content case needs seeded certificates to protect")
		}

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, projection)
		if afterCount != beforeCount || afterChecksum != beforeChecksum {
			t.Fatalf("0106 disturbed existing certificates: %d/%s before, %d/%s after",
				beforeCount, beforeChecksum, afterCount, afterChecksum)
		}

		var claimed int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM certificates
			  WHERE key_origin <> '' OR key_storage <> '' OR key_exportable <> ''`).
			Scan(&claimed); err != nil {
			t.Fatalf("read post-0106 custody: %v", err)
		}
		if claimed != 0 {
			t.Errorf("%d pre-existing certificates came out carrying a custody claim nobody observed; every one must come out unrecorded", claimed)
		}

		// The vocabulary is closed at the database, because a custody claim is
		// evidence an auditor reads.
		if _, err := pool.Exec(ctx,
			`UPDATE certificates SET key_origin = 'somewhere' WHERE true`); err == nil {
			t.Error("0106 accepted an unknown key origin; certificates_key_origin_known must reject it")
		}
	})

	t.Run("0046_secret_store_versions", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 46)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedSecretStoreBackfillContent(t, ctx, pool)

		var versionsTableExists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('secret_store_versions') IS NOT NULL`).Scan(&versionsTableExists); err != nil {
			t.Fatalf("check pre-0046 table existence: %v", err)
		}
		if versionsTableExists {
			t.Fatal("precondition: secret_store_versions must not exist before migration 0046")
		}

		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, `
			SELECT tenant_id::text, name, version::text, encode(sealed, 'hex'), updated_at::text
			  FROM secret_store
			 ORDER BY tenant_id, name, version`)

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, `
			SELECT tenant_id::text, name, version::text, encode(sealed, 'hex'), written_at::text
			  FROM secret_store_versions
			 ORDER BY tenant_id, name, version`)
		if afterCount != beforeCount {
			t.Fatalf("secret_store_versions backfill count mismatch: before=%d after=%d", beforeCount, afterCount)
		}
		if afterChecksum != beforeChecksum {
			t.Fatalf("secret_store_versions backfill changed values: before=%s after=%s", beforeChecksum, afterChecksum)
		}
	})

	t.Run("0051_discovery_finding_triage", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 51)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedDiscoveryFindingBackfillContent(t, ctx, pool)

		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, discoveryFindingStableProjectionSQL())

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, discoveryFindingStableProjectionSQL())
		if afterCount != beforeCount {
			t.Fatalf("discovery_findings count changed across 0051: before=%d after=%d", beforeCount, afterCount)
		}
		if afterChecksum != beforeChecksum {
			t.Fatalf("discovery_findings existing values changed across 0051: before=%s after=%s", beforeChecksum, afterChecksum)
		}

		var count int
		var statusOK, managedIDOK, actorOK, reasonOK, triagedAtOK bool
		if err := pool.QueryRow(ctx, `
			SELECT count(*),
			       bool_and(triage_status = 'unmanaged'),
			       bool_and(managed_identity_id IS NULL),
			       bool_and(triage_actor = ''),
			       bool_and(triage_reason = ''),
			       bool_and(triaged_at IS NULL)
			  FROM discovery_findings`).Scan(&count, &statusOK, &managedIDOK, &actorOK, &reasonOK, &triagedAtOK); err != nil {
			t.Fatalf("query 0051 default-filled columns: %v", err)
		}
		if count != beforeCount || !statusOK || !managedIDOK || !actorOK || !reasonOK || !triagedAtOK {
			t.Fatalf("0051 defaults mismatch: count=%d want=%d status=%t managed_id=%t actor=%t reason=%t triaged_at=%t",
				count, beforeCount, statusOK, managedIDOK, actorOK, reasonOK, triagedAtOK)
		}

		var indexExists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('discovery_findings_triage_status_idx') IS NOT NULL`).Scan(&indexExists); err != nil {
			t.Fatalf("check 0051 triage index: %v", err)
		}
		if !indexExists {
			t.Fatal("expected discovery_findings_triage_status_idx after migration 0051")
		}
	})

	t.Run("0062_notification_routing_policy_metadata", func(t *testing.T) {
		ctx := context.Background()
		prefix, target := splitMigrationsAtVersion(t, 62)
		dsn := createFreshMigrationDatabase(t)
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatalf("connect fresh content database: %v", err)
		}
		t.Cleanup(pool.Close)

		applyMigrationFiles(t, ctx, pool, prefix)
		seedNotificationRoutingPolicyMetadataContent(t, ctx, pool)

		beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, notificationRoutingPolicyStableProjectionSQL())

		applyMigrationFiles(t, ctx, pool, []migrationFile{target})

		afterCount, afterChecksum := checksumQuery(t, ctx, pool, notificationRoutingPolicyStableProjectionSQL())
		if afterCount != beforeCount {
			t.Fatalf("notification_routing_policies count changed across 0062: before=%d after=%d", beforeCount, afterCount)
		}
		if afterChecksum != beforeChecksum {
			t.Fatalf("notification_routing_policies existing values changed across 0062: before=%s after=%s", beforeChecksum, afterChecksum)
		}

		var count int
		var ownerRefOK, ownerEmailOK, digestIntervalOK, digestTimezoneOK bool
		if err := pool.QueryRow(ctx, `
			SELECT count(*),
			       bool_and(owner_ref = ''),
			       bool_and(owner_email = ''),
			       bool_and(digest_interval_seconds = 86400),
			       bool_and(digest_timezone = 'UTC')
			  FROM notification_routing_policies`).Scan(&count, &ownerRefOK, &ownerEmailOK, &digestIntervalOK, &digestTimezoneOK); err != nil {
			t.Fatalf("query 0062 default-filled columns: %v", err)
		}
		if count != beforeCount || !ownerRefOK || !ownerEmailOK || !digestIntervalOK || !digestTimezoneOK {
			t.Fatalf("0062 defaults mismatch: count=%d want=%d owner_ref=%t owner_email=%t digest_interval=%t digest_timezone=%t",
				count, beforeCount, ownerRefOK, ownerEmailOK, digestIntervalOK, digestTimezoneOK)
		}
	})

	t.Run("0072_connector_target_revision_backfill", testMigration0072ConnectorTargetRevisionBackfill)
	t.Run("0075_dynamic_secret_preparation_default", testMigration0075DynamicSecretPreparationDefault)
	t.Run("0077_idempotency_request_binding_default", testMigration0077IdempotencyRequestBindingDefault)
	t.Run("0078_dynamic_secret_request_binding_default", testMigration0078DynamicSecretRequestBindingDefault)
	t.Run("0079_managed_key_request_binding_default", testMigration0079ManagedKeyRequestBindingDefault)
	t.Run("0080_external_ca_request_binding_defaults", testMigration0080ExternalCARequestBindingDefaults)
	t.Run("0081_dynamic_secret_command_backfill", testMigration0081DynamicSecretCommandBackfill)
	t.Run("0082_connector_right_size_operation_defaults", testMigration0082ConnectorRightSizeOperationDefaults)
	t.Run("0083_outbox_effect_lane_default", testMigration0083OutboxEffectLaneDefault)
	t.Run("0089_gcp_workload_identity_default", testMigration0089GCPWorkloadIdentityDefault)
	t.Run("0090_azure_workload_identity_defaults", testMigration0090AzureWorkloadIdentityDefaults)
	t.Run("0092_idempotency_result_codec_classification", testMigration0092IdempotencyResultCodecClassification)
	t.Run("0094_crypto_asset_projection_order_defaults", testMigration0094CryptoAssetProjectionOrderDefaults)
	t.Run("0136_fleet_reissuance_cursor_defaults", testMigration0136FleetReissuanceCursorDefaults)
	t.Run("0137_relay_external_pollers", testMigration0137RelayExternalPollers)
}

// 0546 (C0482): existing AD CS posture rows keep their content and carry the
// empty source until a sweep replaces them.
// 0548 (C0376): existing discovery sources keep their content and start with
// no configurer, so none redeems a credential until a member saves it again.
func testMigration0548DiscoverySourcesStartWithoutAConfigurer(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, kind, name, config::text FROM discovery_sources ORDER BY 1, 2`
	runPopulatedDefaultMigrationHarness(t, 548, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO discovery_sources (id, tenant_id, kind, name, config, created_at, updated_at)
					VALUES ($1, $2, 'adcs', $3, '{"password_ref":"secret://directory/bind"}',
						'2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z')`,
					fmt.Sprintf("00000000-0000-4000-8548-%012d", i+1), tenantID, fmt.Sprintf("pre-0548-%d", i)); err != nil {
					t.Fatalf("seed discovery source for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows, unattributed int
			if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE configured_by = '')
				FROM discovery_sources WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &unattributed); err != nil {
				t.Fatal(err)
			}
			if rows != want || unattributed != want {
				t.Fatalf("0548 rows=%d without a configurer=%d, want %d of each", rows, unattributed, want)
			}
		})
}

// 0547 (C0376): existing MDM schedules keep their content and start with no
// configurer, so none redeems a token until a member saves it again.
func testMigration0547MDMPollSchedulesStartWithoutAConfigurer(t *testing.T) {
	const stable = `SELECT tenant_id::text, mdm, base_url, token_ref, interval_seconds::text, enabled::text
		FROM mdm_poll_schedules ORDER BY 1, 2`
	runPopulatedDefaultMigrationHarness(t, 547, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for _, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_poll_schedules (tenant_id, mdm, base_url, token_ref, interval_seconds, enabled)
					VALUES ($1, 'jamf', 'https://mdm.example.test', 'secret://mdm/token', 600, false)`, tenantID); err != nil {
					t.Fatalf("seed MDM poll schedule for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows, unattributed int
			if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE configured_by = '')
				FROM mdm_poll_schedules WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &unattributed); err != nil {
				t.Fatal(err)
			}
			if rows != want || unattributed != want {
				t.Fatalf("0547 rows=%d without a configurer=%d, want %d of each", rows, unattributed, want)
			}
		})
}

func testMigration0546ADCSPostureRowsStartWithoutASource(t *testing.T) {
	const stable = `SELECT tenant_id::text, 'template', domain, template, worst_severity, observed_by, observed_at::text
		FROM adcs_template_posture
		UNION ALL
		SELECT tenant_id::text, 'service', domain, service, worst_severity, observed_by, observed_at::text
		FROM adcs_enrollment_service_posture ORDER BY 1, 2, 3, 4`
	runPopulatedDefaultMigrationHarness(t, 546, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for _, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO adcs_template_posture
					(tenant_id, domain, template, worst_severity, observed_by, observed_at)
					VALUES ($1, 'CORP-CA', 'User', 'high', 'relay-1', '2026-11-01T00:00:00Z')`, tenantID); err != nil {
					t.Fatalf("seed AD CS template posture for %s: %v", tenantID, err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO adcs_enrollment_service_posture
					(tenant_id, domain, service, agent_restriction_state, agent_restriction_source, observed_by, observed_at)
					VALUES ($1, 'CORP-CA', 'CORP-CA', 'unobserved', '', 'relay-1', '2026-11-01T00:00:00Z')`, tenantID); err != nil {
					t.Fatalf("seed AD CS service posture for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows, unsourced int
			if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE source_id = '') FROM (
				SELECT source_id FROM adcs_template_posture WHERE tenant_id IN ($1,$2)
				UNION ALL
				SELECT source_id FROM adcs_enrollment_service_posture WHERE tenant_id IN ($1,$2)) rows`, tenantA, tenantB).
				Scan(&rows, &unsourced); err != nil {
				t.Fatal(err)
			}
			if rows != want || unsourced != want {
				t.Fatalf("0546 rows=%d without a source=%d, want %d of each", rows, unsourced, want)
			}
		})
}

// 0545 (M0066): existing trust sources keep their content and start at
// sequence zero, so the first event applied after the upgrade is never taken
// for a replay.
func testMigration0545AttesterTrustSourcesStartAtSequenceZero(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, name, method, issuer, audience,
			enabled::text, rotation_version::text, created_at::text, updated_at::text
		FROM workload_attester_trust_sources ORDER BY 1, 2`
	runPopulatedDefaultMigrationHarness(t, 545, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO workload_attester_trust_sources
					(id, tenant_id, name, method, issuer, audience, enabled, created_at, updated_at)
					VALUES ($1,$2,$3,'k8s_sat','https://kubernetes.default.svc','trstctl',true,
						'2026-11-01T00:00:00Z','2026-11-01T00:00:00Z')`,
					fmt.Sprintf("00000000-0000-4000-8545-%012d", i+1), tenantID,
					fmt.Sprintf("pre-0545-%d", i)); err != nil {
					t.Fatalf("seed attester trust source for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var sources, atZero int
			if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE last_event_sequence = 0)
				FROM workload_attester_trust_sources WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).
				Scan(&sources, &atZero); err != nil {
				t.Fatal(err)
			}
			if sources != want || atZero != want {
				t.Fatalf("0545 sources=%d at sequence zero=%d, want %d of each", sources, atZero, want)
			}
		})
}

func testMigration0511LegacyAttesterTrustRequiresAdminReview(t *testing.T) {
	const stable = `SELECT tenant_id::text, 'source', id::text, name, method, issuer,
			audience, enabled::text, '' AS event_id, '' AS status
		FROM workload_attester_trust_sources
		UNION ALL
		SELECT tenant_id::text, 'command', source_id::text, event_type, event_time::text,
			encode(event_payload, 'hex'), request_binding, target_disabled::text,
			event_id::text, status
		FROM workload_attester_trust_commands
		ORDER BY 1, 2, 3`
	runPopulatedDefaultMigrationHarness(t, 511, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				sourceID := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
				eventID := fmt.Sprintf("00000000-0000-4000-8001-%012d", i+1)
				if _, err := pool.Exec(ctx, `INSERT INTO workload_attester_trust_sources
					(id, tenant_id, name, method, issuer, audience, enabled, created_at, updated_at)
					VALUES ($1,$2,$3,'k8s_sat','https://kubernetes.default.svc','trstctl',true,
						'2026-11-01T00:00:00Z','2026-11-01T00:00:00Z')`,
					sourceID, tenantID, fmt.Sprintf("pre-0511-%d", i)); err != nil {
					t.Fatalf("seed legacy attester trust source for %s: %v", tenantID, err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO workload_attester_trust_commands
					(tenant_id, source_id, event_id, event_type, event_time, event_payload,
						payload_sha256, binding_sha256, request_binding, target_disabled)
					VALUES ($1,$2,$3,'workload.attester_trust_source.upserted',
						'2026-11-01T00:00:00Z',$4,$5,$5,$5,false)`,
					tenantID, sourceID, eventID, []byte(`{}`), strings.Repeat("a", 64)); err != nil {
					t.Fatalf("seed legacy attester trust command for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var sources, commands int
			var reviewRequired, versionOne bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(admin_review_required)
				FROM workload_attester_trust_sources WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).
				Scan(&sources, &reviewRequired); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(event_schema_version = 1)
				FROM workload_attester_trust_commands WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).
				Scan(&commands, &versionOne); err != nil {
				t.Fatal(err)
			}
			if sources != want/2 || commands != want/2 || !reviewRequired || !versionOne {
				t.Fatalf("0511 legacy trust authority changed: sources=%d commands=%d want_each=%d review=%t version_one=%t",
					sources, commands, want/2, reviewRequired, versionOne)
			}
		})
}

func testMigration0509DNS01PrivateEgressStartsUnadmitted(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, name, provider, config::text
		FROM acme_dns01_provider_configs ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 509, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				_, err := pool.Exec(ctx, `INSERT INTO acme_dns01_provider_configs
					(id, tenant_id, name, provider, config, created_at, updated_at)
					VALUES ($1,$2,$3,'webhook',$4,'2026-11-01T00:00:00Z','2026-11-01T00:00:00Z')`,
					fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1), tenantID,
					fmt.Sprintf("pre-0509-%d", i), `{"endpoint":"http://127.0.0.1:8000","allow_private_endpoint":true}`)
				if err != nil {
					t.Fatalf("seed pre-0509 DNS-01 config for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unadmitted bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(NOT allow_private_endpoint
				AND cardinality(private_egress_cidrs) = 0 AND private_egress_admission_version = 0)
				FROM acme_dns01_provider_configs WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).
				Scan(&rows, &unadmitted); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unadmitted {
				t.Fatalf("0509 legacy DNS-01 configs gained private authority: rows=%d want=%d unadmitted=%t", rows, want, unadmitted)
			}
		})
}

func testMigration0508ProviderOperatorRevisionStartsUnknown(t *testing.T) {
	const stable = `SELECT tenant_id::text, id, external_id, user_name, email, display_name,
		role, active::text, source, created_at::text, updated_at::text,
		COALESCE(deprovisioned_at::text, '') FROM provider_operators ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 508, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				_, err := pool.Exec(ctx, `INSERT INTO provider_operators
					(tenant_id, id, external_id, user_name, role, active, source, created_at, updated_at)
					VALUES ($1,$2,$3,$4,'admin',true,'legacy',
					'2026-11-01T00:00:00Z','2026-11-01T00:00:00Z')`,
					tenantID, fmt.Sprintf("pre-0508-%d", i), fmt.Sprintf("external-%d", i),
					fmt.Sprintf("pre-0508-%d@example.test", i))
				if err != nil {
					t.Fatalf("seed pre-0508 Provider operator for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unknown bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(revision_event_id = '')
				FROM provider_operators WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).
				Scan(&rows, &unknown); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unknown {
				t.Fatalf("0508 changed legacy Provider operator revisions: rows=%d want=%d unknown=%t", rows, want, unknown)
			}
		})
}

func testMigration0507RecordingHeadersStartEmpty(t *testing.T) {
	const stable = `SELECT tenant_id::text, session_id::text, ord::text, attempt::text,
		seq::text, object_ref, sha256, sealed_sha256, chain, size::text,
		stored_at::text FROM pam_session_recording_chunks ORDER BY tenant_id, session_id, ord`
	runPopulatedDefaultMigrationHarness(t, 507, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				_, err := pool.Exec(ctx, `INSERT INTO pam_session_recording_chunks
					(tenant_id, session_id, ord, attempt, seq, object_ref, sha256,
					 sealed_sha256, chain, size, stored_at)
					VALUES ($1,$2,0,1,0,$3,$4,$5,$6,17,'2026-10-01T00:00:00Z')`,
					tenantID, fmt.Sprintf("50700000-0000-4000-8000-%012d", i+1),
					fmt.Sprintf("recordings/pre-0507/%d", i), strings.Repeat("a", 64),
					strings.Repeat("b", 64), strings.Repeat("c", 64))
				if err != nil {
					t.Fatalf("seed pre-0507 recording chunk for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty, zero bool
			if err := pool.QueryRow(ctx, `SELECT count(*),
				bool_and(octet_length(rewrap_header) = 0),
				bool_and(rewrap_event_sequence = 0)
				FROM pam_session_recording_chunks WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).
				Scan(&rows, &empty, &zero); err != nil {
				t.Fatal(err)
			}
			if rows != want || !empty || !zero {
				t.Fatalf("0507 historical wraps changed: rows=%d want=%d empty=%t sequence_zero=%t",
					rows, want, empty, zero)
			}
		})
}

func testMigration0506SwitchingPrivateWatchStartsUnattributed(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, name, format, preview_digest,
		rows_total::text, counts::text, gap_counts::text, rows_recorded::text,
		rows_applied::text, status, created_by, created_at::text,
		COALESCE(completed_at::text, ''), watch_round::text, watch_pending::text,
		watch_allow_private::text, watch_private_cidrs::text,
		COALESCE(watch_requested_at::text, ''), watch_requested_by,
		event_sequence::text FROM switching_imports ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 506, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				private := i == 0
				requester := "legacy-operator"
				cidrs := []string{}
				if private {
					requester = "scheduler"
					cidrs = []string{"10.24.0.0/16"}
				}
				if _, err := pool.Exec(ctx, `INSERT INTO switching_imports
					(tenant_id, id, name, format, preview_digest, rows_total,
					 status, created_by, created_at, watch_round, watch_pending,
					 watch_allow_private, watch_private_cidrs, watch_requested_at,
					 watch_requested_by, event_sequence)
					VALUES ($1,$2,$3,'csv','sha256:owned',2,'completed',
					 'legacy-operator','2026-10-01T00:00:00Z'::timestamptz,
					 3,1,$4,$5,'2026-10-02T00:00:00Z'::timestamptz,$6,42)`,
					tenantID, fmt.Sprintf("50600000-0000-4000-8000-%012d", i+1),
					fmt.Sprintf("legacy import %d", i), private, cidrs, requester); err != nil {
					t.Fatalf("seed pre-0506 watch for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unknown bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(watch_grant_by = '')
				FROM switching_imports WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).
				Scan(&rows, &unknown); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unknown {
				t.Fatalf("0506 attributed historical private watch grants: rows=%d want=%d unknown=%t", rows, want, unknown)
			}
		})
}

func testMigration0504TicketIntakeSourceStartsUnattributed(t *testing.T) {
	const stable = `SELECT id::text, tenant_id::text, subject, requester, status,
		ticket_ref, expires_at::text FROM issuance_requests ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 504, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO issuance_requests
					(id, tenant_id, subject, requester, ticket_ref, expires_at)
					VALUES ($1,$2,$3,'legacy-requester',$4,'2026-12-01T00:00:00Z')`,
					fmt.Sprintf("50400000-0000-4000-8000-%012d", i+1), tenantID,
					fmt.Sprintf("legacy-request-%d.example.test", i), fmt.Sprintf("INC-%d", i)); err != nil {
					t.Fatalf("seed pre-0504 request for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unknown bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(ticket_source = '')
				FROM issuance_requests WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &unknown); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unknown {
				t.Fatalf("0504 invented historical ticket sources: rows=%d want=%d unknown=%t", rows, want, unknown)
			}
		})
}

func testMigration0505NotificationChannelsStartUnattributed(t *testing.T) {
	const stable = `SELECT tenant_id::text, id, channel_type, label, endpoint_url,
		credential_ref, enabled::text, created_at::text, updated_at::text
		FROM notification_channels ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 505, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO notification_channels
					(tenant_id, id, channel_type, label, endpoint_url, credential_ref,
					 enabled, created_at, updated_at)
					VALUES ($1,'webhook','webhook',$2,$3,$4,true,
					 '2026-10-01T00:00:00Z'::timestamptz,
					 '2026-10-01T00:00:00Z'::timestamptz)`,
					tenantID, fmt.Sprintf("legacy webhook %d", i),
					fmt.Sprintf("https://notify%d.example.test/hook", i),
					fmt.Sprintf("secret://legacy/channel/%d", i)); err != nil {
					t.Fatalf("seed pre-0505 channel for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unknown bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(configured_by = '' AND configured_by_ref = '')
				FROM notification_channels WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &unknown); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unknown {
				t.Fatalf("0505 invented historical channel configurers: rows=%d want=%d unknown=%t", rows, want, unknown)
			}
		})
}

// Historical API tokens have no authenticated minter evidence. The upgrade
// must leave that identity unknown rather than inventing an owner from the
// token subject, which may be a delegated service account.
func testMigration0500APITokenMinterStartsUnattributed(t *testing.T) {
	const stable = `SELECT id::text, tenant_id::text, token_hash, subject,
		scopes::text, expires_at::text, created_at::text, revoked_at::text,
		revoked_by, revocation_reason, subject_ref, delegated
		FROM api_tokens ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 500, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO api_tokens
					(id, tenant_id, token_hash, subject, scopes, created_at, subject_ref, delegated)
					VALUES ($1,$2,$3,$4,ARRAY['certs:read'],
					'2026-10-01T00:00:00Z'::timestamptz,$5,$6)`,
					fmt.Sprintf("50000000-0000-4000-8000-%012d", i+1), tenantID,
					strings.Repeat(fmt.Sprintf("%x", i+1), 64),
					fmt.Sprintf("legacy-token-subject-%d", i+1),
					strings.Repeat(fmt.Sprintf("%x", i+3), 64), i == 1); err != nil {
					t.Fatalf("seed pre-0500 token for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unknown bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(minted_by = '' AND minted_by_ref = '')
				FROM api_tokens WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &unknown); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unknown {
				t.Fatalf("0500 invented historical token minters: rows=%d want=%d unknown=%t", rows, want, unknown)
			}
		})
}

func testMigration0554APITokenMintedViaStartsEmpty(t *testing.T) {
	const stable = `SELECT id::text, tenant_id::text, token_hash, subject,
		scopes::text, expires_at::text, created_at::text, revoked_at::text,
		revoked_by, revocation_reason, subject_ref, delegated, minted_by, minted_by_ref
		FROM api_tokens ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 554, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO api_tokens
					(id, tenant_id, token_hash, subject, scopes, created_at, subject_ref)
					VALUES ($1,$2,$3,$4,ARRAY['certs:read'],
					'2026-10-01T00:00:00Z'::timestamptz,$5)`,
					fmt.Sprintf("55400000-0000-4000-8000-%012d", i+1), tenantID,
					strings.Repeat(fmt.Sprintf("%x", i+1), 64),
					fmt.Sprintf("legacy-token-subject-%d", i+1),
					strings.Repeat(fmt.Sprintf("%x", i+3), 64)); err != nil {
					t.Fatalf("seed pre-0554 token for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(minted_via = '')
				FROM api_tokens WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &empty); err != nil {
				t.Fatal(err)
			}
			if rows != want || !empty {
				t.Fatalf("0554 invented historical minting credentials: rows=%d want=%d empty=%t", rows, want, empty)
			}
		})
}

func testMigration0558AgentCertificateBindingParentStartsEmpty(t *testing.T) {
	const stable = `SELECT tenant_id::text, agent_id::text, serial, fingerprint,
		not_after::text, event_seq::text
		FROM agent_certificate_bindings ORDER BY tenant_id, agent_id, serial`
	runPopulatedDefaultMigrationHarness(t, 558, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO agent_certificate_bindings
					(tenant_id, agent_id, serial, fingerprint, not_after, event_seq)
					VALUES ($1,$2,$3,$4,'2026-12-01T00:00:00Z'::timestamptz,$5)`,
					tenantID, fmt.Sprintf("55800000-0000-4000-8000-%012d", i+1),
					fmt.Sprintf("0%d", i+1), strings.Repeat(fmt.Sprintf("%x", i+1), 64), i+1); err != nil {
					t.Fatalf("seed pre-0558 binding for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(parent_serial = '')
				FROM agent_certificate_bindings WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &empty); err != nil {
				t.Fatal(err)
			}
			if rows != want || !empty {
				t.Fatalf("0558 invented certificate lineage: rows=%d want=%d empty=%t", rows, want, empty)
			}
		})
}

func testMigration0559ProviderBreakglassApproverEmailStartsEmpty(t *testing.T) {
	const stable = `SELECT id, tenant_id::text, operator_id, operator_email, reason,
		requested_at::text, expires_at::text, consented_by, COALESCE(consented_by_2, '')
		FROM provider_breakglass_grants ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 559, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO provider_breakglass_grants
					(id, tenant_id, operator_id, operator_email, reason, requested_at, expires_at, consented_by)
					VALUES ($1,$2,'op','op@example.test','legacy',
					'2026-10-01T00:00:00Z'::timestamptz,'2026-10-01T01:00:00Z'::timestamptz,$3)`,
					fmt.Sprintf("grant-0559-%d", i+1), tenantID, fmt.Sprintf("approver-%d", i+1)); err != nil {
					t.Fatalf("seed pre-0559 grant for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(consented_by_email = '' AND consented_by_2_email = '')
				FROM provider_breakglass_grants WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &empty); err != nil {
				t.Fatal(err)
			}
			if rows != want || !empty {
				t.Fatalf("0559 invented approver e-mails: rows=%d want=%d empty=%t", rows, want, empty)
			}
		})
}

// N0220: a tenant that exists when 0569 runs is marked scheme 1 (unkeyed, no
// salt), so the references already in its rows and events keep matching. The
// migration invents no key for it and leaves the tenants themselves untouched.
func testMigration0569ExistingTenantsKeepUnkeyedPrivacyReferences(t *testing.T) {
	const stable = `SELECT tenant_id::text, name FROM tenants ORDER BY tenant_id`
	runPopulatedDefaultMigrationHarness(t, 569, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)
					ON CONFLICT (tenant_id) DO NOTHING`, tenantID, fmt.Sprintf("pre-0569-tenant-%d", i+1)); err != nil {
					t.Fatalf("seed pre-0569 tenant %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unkeyed bool
			if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(bool_and(scheme = 1 AND octet_length(salt) = 0), false)
				FROM tenant_privacy_ref_keys`).Scan(&rows, &unkeyed); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unkeyed {
				t.Fatalf("0569 marked %d of %d existing tenants, all unkeyed = %t", rows, want, unkeyed)
			}
			var missing int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM tenants t
				WHERE NOT EXISTS (SELECT 1 FROM tenant_privacy_ref_keys k WHERE k.tenant_id = t.tenant_id)`).Scan(&missing); err != nil {
				t.Fatal(err)
			}
			if missing != 0 {
				t.Fatalf("0569 left %d existing tenants without a scheme row", missing)
			}
		})
}

func testMigration0560BrowserSessionSAMLSessionIndexStartsEmpty(t *testing.T) {
	const stable = `SELECT tenant_id::text, session_hash, subject_hash, expires_at::text,
		created_at::text, auth_method FROM browser_sessions ORDER BY tenant_id, session_hash`
	runPopulatedDefaultMigrationHarness(t, 560, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO browser_sessions
					(tenant_id, session_hash, subject_hash, expires_at, created_at, last_seen_at)
					VALUES ($1,$2,$3,'2026-12-01T01:00:00Z'::timestamptz,'2026-12-01T00:00:00Z'::timestamptz,
					'2026-12-01T00:00:00Z'::timestamptz)`,
					tenantID, strings.Repeat(fmt.Sprintf("%x", i+1), 64), strings.Repeat("9", 64)); err != nil {
					t.Fatalf("seed pre-0560 session for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(saml_session_index_hash = '')
				FROM browser_sessions WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &empty); err != nil {
				t.Fatal(err)
			}
			if rows != want || !empty {
				t.Fatalf("0560 invented SAML session indexes: rows=%d want=%d empty=%t", rows, want, empty)
			}
		})
}

func testMigration0589InstallClaimsStartWithoutAClaimDigest(t *testing.T) {
	const stable = `SELECT tenant_id::text, state, claimed_at::text, claimed_by, updated_at::text FROM install_state ORDER BY 1`
	runPopulatedDefaultMigrationHarness(t, 589, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO install_state (tenant_id, state, claimed_at, claimed_by, updated_at)
					VALUES ($1, 'claimed', '2026-12-01T00:00:00Z'::timestamptz, $2, '2026-12-01T00:00:00Z'::timestamptz)`,
					tenantID, fmt.Sprintf("pre-0589-admin-%d", i)); err != nil {
					t.Fatalf("seed pre-0589 install state for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(claim_digest = '')
				FROM install_state WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &empty); err != nil {
				t.Fatal(err)
			}
			// A claim made before the digest existed has none, so no retry can
			// ever be taken for that claim's own.
			if rows != want || !empty {
				t.Fatalf("0589 invented claim digests: rows=%d want=%d empty=%t", rows, want, empty)
			}
		})
}

func testMigration0571UsageWindowsStartWithoutReplica(t *testing.T) {
	const stable = `SELECT tenant_id::text, kind, credential_id, source, action, window_start::text,
		max_count::text, event_sequence::text FROM credential_usage_windows ORDER BY 1, 3, 4, 5, 6`
	runPopulatedDefaultMigrationHarness(t, 571, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO credential_usage_windows
					(tenant_id, kind, credential_id, source, action, window_start, max_count, event_sequence)
					VALUES ($1,'api_token',$2,'10.0.0.0/24','secret_read','2026-12-01T00:00:00Z'::timestamptz,8,$3)`,
					tenantID, fmt.Sprintf("pre-0571-%d", i), i+1); err != nil {
					t.Fatalf("seed pre-0571 usage window for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(replica = '')
				FROM credential_usage_windows WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &empty); err != nil {
				t.Fatal(err)
			}
			if rows != want || !empty {
				t.Fatalf("0571 invented replicas: rows=%d want=%d empty=%t", rows, want, empty)
			}
		})
}

func testMigration0574FederationPeersStartWithoutTenantHolds(t *testing.T) {
	const stable = `SELECT peer_id, source_seq::text, updated_at::text FROM federation_peer_checkpoints ORDER BY 1`
	runPopulatedDefaultMigrationHarness(t, 574, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, peer := range []string{"pre-0574-east", "pre-0574-west"} {
				if _, err := pool.Exec(ctx, `INSERT INTO federation_peer_checkpoints (peer_id, source_seq, updated_at)
					VALUES ($1, $2, '2026-12-01T00:00:00Z'::timestamptz)`, peer, 40+i); err != nil {
					t.Fatalf("seed pre-0574 peer cursor %s: %v", peer, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(tenant_holds = '{}'::jsonb)
				FROM federation_peer_checkpoints`).Scan(&rows, &empty); err != nil {
				t.Fatal(err)
			}
			if rows != want || !empty {
				t.Fatalf("0574 invented tenant holds: rows=%d want=%d empty=%t", rows, want, empty)
			}
		})
}

// TestMigration0573AttachesTheReplicaKeyToPopulatedUsageWindows proves the
// C0079 upgrade on a populated table: the online index build (0572) and the
// catalog-only primary-key attach (0573) leave every recorded window as it
// was, and afterwards a second replica's count for the same hour is a second
// row while the same replica's is still refused.
func TestMigration0573AttachesTheReplicaKeyToPopulatedUsageWindows(t *testing.T) {
	ctx := context.Background()
	prefix, onlineIndex := splitMigrationsAtVersion(t, 572)
	if onlineIndex.name != "0572_usage_window_replica_key_index_no_transaction.sql" || !onlineIndex.noTx {
		t.Fatalf("migration 0572 classification = name:%q no_tx:%t", onlineIndex.name, onlineIndex.noTx)
	}
	var attach migrationFile
	for _, migration := range orderedMigrationFiles(t) {
		if migration.version == 573 {
			attach = migration
			break
		}
	}
	if attach.name != "0573_usage_window_replica_primary_key_attach.sql" || attach.noTx {
		t.Fatalf("migration 0573 classification = name:%q no_tx:%t", attach.name, attach.noTx)
	}
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	oldKey := []string{"tenant_id", "kind", "credential_id", "source", "action", "window_start"}
	assertPrimaryKeyColumns(t, ctx, pool, "credential_usage_windows", oldKey)

	const insert = `INSERT INTO credential_usage_windows
		(tenant_id, kind, credential_id, source, action, window_start, max_count, event_sequence, replica)
		VALUES ($1,'api_token',$2,'10.0.0.0/24','secret_read','2026-12-01T00:00:00Z'::timestamptz,8,$3,$4)`
	for i, tenantID := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, insert, tenantID, fmt.Sprintf("pre-0573-%d", i), i+1, ""); err != nil {
			t.Fatalf("seed pre-0573 usage window for %s: %v", tenantID, err)
		}
	}
	const stable = `SELECT tenant_id::text, kind, credential_id, source, action, window_start::text,
		max_count::text, event_sequence::text, replica FROM credential_usage_windows ORDER BY 1, 3, 4, 5, 6, 9`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)

	applyMigrationFiles(t, ctx, pool, []migrationFile{onlineIndex, attach})
	assertPrimaryKeyColumns(t, ctx, pool, "credential_usage_windows", append(oldKey, "replica"))
	assertIndexReady(t, ctx, pool, "credential_usage_windows_pkey")
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if beforeCount != 2 || beforeCount != afterCount || beforeChecksum != afterChecksum {
		t.Fatalf("0572/0573 disturbed usage windows: before=%d/%s after=%d/%s",
			beforeCount, beforeChecksum, afterCount, afterChecksum)
	}
	if _, err := pool.Exec(ctx, insert, tenantA, "pre-0573-0", 99, "replica-b"); err != nil {
		t.Fatalf("a second replica's count for the same hour was refused: %v", err)
	}
	if _, err := pool.Exec(ctx, insert, tenantA, "pre-0573-0", 100, "replica-b"); err == nil {
		t.Fatal("the same replica recorded the same hour twice")
	}
}

func testMigration0561WorkloadAttesterMaxAgeStartsUnlimited(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, name, method, issuer, audience,
			enabled::text, rotation_version::text, created_at::text, updated_at::text
		FROM workload_attester_trust_sources ORDER BY 1, 2`
	runPopulatedDefaultMigrationHarness(t, 561, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO workload_attester_trust_sources
					(id, tenant_id, name, method, issuer, audience, enabled, created_at, updated_at)
					VALUES ($1,$2,$3,'aws_iid','','',true,'2026-11-01T00:00:00Z','2026-11-01T00:00:00Z')`,
					fmt.Sprintf("00000000-0000-4000-8561-%012d", i+1), tenantID,
					fmt.Sprintf("pre-0561-%d", i)); err != nil {
					t.Fatalf("seed attester trust source for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var unlimited bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(max_age_seconds = 0)
				FROM workload_attester_trust_sources WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &unlimited); err != nil {
				t.Fatal(err)
			}
			if rows != want || !unlimited {
				t.Fatalf("0561 invented document age limits: rows=%d want=%d unlimited=%t", rows, want, unlimited)
			}
		})
}

func testMigration0153SecretSyncTargetOrder(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 153)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh 0153 content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	type row struct {
		tenant, id, target, remoteKey, status string
	}
	rows := []row{
		{tenantA, "sync-a-ci-first", "ci", "/TOKEN/", "failed"},
		{tenantA, "sync-a-ci-second", "ci", "TOKEN", "failed"},
		{tenantA, "sync-a-vault", "vault", "TOKEN", "failed"},
		{tenantB, "sync-b-ci", "ci", "TOKEN", "failed"},
	}
	outboxIDs := make(map[string]int64, len(rows))
	for index, candidate := range rows {
		var outboxID int64
		if err := pool.QueryRow(ctx, `
			INSERT INTO outbox
			       (tenant_id, destination, effect_lane, payload, idempotency_key,
			        status, attempts, last_error)
			VALUES ($1, $2, $3, $4, $5, $6, 1, 'legacy receiver failure')
			RETURNING id`, candidate.tenant, "secret.sync."+candidate.target,
			"secret.sync:"+candidate.target,
			migration0153SecretSyncPayload(candidate.id, candidate.target, candidate.remoteKey, "binding:"+candidate.id),
			"migration-0153:"+candidate.id, candidate.status).Scan(&outboxID); err != nil {
			t.Fatalf("seed 0153 outbox %s: %v", candidate.id, err)
		}
		outboxIDs[candidate.id] = outboxID
		if _, err := pool.Exec(ctx, `
			INSERT INTO secret_sync_jobs
			       (tenant_id, id, secret_name, secret_version, target, remote_key,
			        value_digest, status, outbox_id, attempts, last_error,
			        idempotency_key, request_binding,
			        requested_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1,
			        'legacy receiver failure', $10, $11,
			        '2026-08-10T12:00:00Z', '2026-08-10T12:00:00Z')`,
			candidate.tenant, candidate.id, "migration/secret", index+1,
			candidate.target, candidate.remoteKey, strings.Repeat("a", 64), candidate.status,
			outboxID, "migration-0153:"+candidate.id, "binding:"+candidate.id); err != nil {
			t.Fatalf("seed 0153 job %s: %v", candidate.id, err)
		}
	}

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	wantOrders := map[string]int64{
		"sync-a-ci-first": -1, "sync-a-ci-second": -2,
		"sync-a-vault": -1, "sync-b-ci": -1,
	}
	for id, want := range wantOrders {
		var got int64
		if err := pool.QueryRow(ctx,
			`SELECT target_order FROM secret_sync_jobs WHERE id = $1`, id).Scan(&got); err != nil {
			t.Fatalf("read 0153 target order %s: %v", id, err)
		}
		if got != want {
			t.Fatalf("0153 target order %s=%d, want %d", id, got, want)
		}
		var outboxOrder int64
		var fromEvent bool
		var effectState, failureDetail string
		var receiverStarts int64
		var failureAttempts int
		if err := pool.QueryRow(ctx,
			`SELECT secret_sync_target_order, secret_sync_order_from_event,
			        secret_sync_receiver_effect_state, secret_sync_receiver_io_starts,
			        secret_sync_failure_detail, secret_sync_failure_attempts
			   FROM outbox WHERE id = $1`, outboxIDs[id]).Scan(
			&outboxOrder, &fromEvent, &effectState, &receiverStarts, &failureDetail, &failureAttempts); err != nil {
			t.Fatalf("read 0153 outbox order %s: %v", id, err)
		}
		if outboxOrder != want || fromEvent || effectState != "effect_possible" ||
			receiverStarts != 1 || failureDetail != "" || failureAttempts != 0 {
			t.Fatalf("0153 outbox authority %s=(order:%d,event:%t,state:%q,starts:%d,detail:%q,failure-attempts:%d), want conservative legacy failed ambiguity",
				id, outboxOrder, fromEvent, effectState, receiverStarts, failureDetail, failureAttempts)
		}
		var receiptType, receiptDigest string
		var receiptSequence int64
		var receiptFromEvent bool
		if err := pool.QueryRow(ctx, `
			SELECT terminal_event_type, terminal_event_sequence,
			       terminal_event_digest, terminal_event_from_event
			  FROM secret_sync_jobs WHERE id = $1`, id).Scan(
			&receiptType, &receiptSequence, &receiptDigest, &receiptFromEvent); err != nil {
			t.Fatalf("read 0153 terminal receipt %s: %v", id, err)
		}
		if receiptType != "legacy.secret.sync.failed" || receiptSequence != -want ||
			len(receiptDigest) != 64 || receiptFromEvent {
			t.Fatalf("0153 terminal receipt %s=(%q,%d,%q,event:%t), want synthetic legacy receipt",
				id, receiptType, receiptSequence, receiptDigest, receiptFromEvent)
		}
	}

	var uniqueReady, rlsEnabled, rlsForced bool
	if err := pool.QueryRow(ctx, `
		SELECT i.indisunique AND i.indisready AND i.indisvalid,
		       c.relrowsecurity, c.relforcerowsecurity
		  FROM pg_class c
		  JOIN pg_index i ON i.indrelid = c.oid
		  JOIN pg_class idx ON idx.oid = i.indexrelid
		 WHERE c.relname = 'secret_sync_jobs'
		   AND idx.relname = 'secret_sync_jobs_target_order_idx'`).Scan(&uniqueReady, &rlsEnabled, &rlsForced); err != nil {
		t.Fatalf("inspect 0153 index/RLS: %v", err)
	}
	if !uniqueReady || !rlsEnabled || !rlsForced {
		t.Fatalf("0153 index/RLS unique_ready=%t enabled=%t forced=%t", uniqueReady, rlsEnabled, rlsForced)
	}
	assertIndexReady(t, ctx, pool, "outbox_secret_sync_idempotency_idx")

	// An old writer omits the event order and now fails closed. A new writer copies
	// one exact AN-2 sequence into both halves; direct rewrites are rejected.
	if _, err := pool.Exec(ctx, `
		INSERT INTO outbox (tenant_id, destination, effect_lane, payload, idempotency_key)
		VALUES ($1, 'secret.sync.ci', 'secret.sync:ci', $2, 'migration-0153:old-writer')`,
		tenantA, []byte(`{"sealed":"old"}`)); err == nil {
		t.Fatal("0153 accepted an old secret-sync writer without event target order")
	}
	spoofRestoreTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofRestoreTx.Exec(ctx, `SET LOCAL ROLE trstctl_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := spoofRestoreTx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := spoofRestoreTx.Exec(ctx, `SET LOCAL trstctl.postgres_state_restore = 'true'`); err != nil {
		t.Fatal(err)
	}
	_, spoofRestoreErr := spoofRestoreTx.Exec(ctx, `
		INSERT INTO outbox
		       (tenant_id, destination, effect_lane, payload, idempotency_key,
		        secret_sync_target_order, secret_sync_order_from_event,
		        secret_sync_receiver_effect_state, secret_sync_receiver_io_starts)
		VALUES ($1, 'secret.sync.ci', 'secret.sync:ci', $2,
		        'migration-0153:spoofed-restore', 99, true, 'effect_possible', 2)`,
		tenantA, migration0153SecretSyncPayload("sync-a-ci-spoofed-restore", "ci", "SPOOF", "binding:spoofed-restore"))
	_ = spoofRestoreTx.Rollback(ctx)
	if spoofRestoreErr == nil || !strings.Contains(spoofRestoreErr.Error(), "new secret-sync outbox rows require a positive AN-2 event order") {
		t.Fatalf("0153 application-role restore-marker spoof error=%v, want receiver-authority insert rejection", spoofRestoreErr)
	}
	var thirdOutbox int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO outbox
		       (tenant_id, destination, effect_lane, payload, idempotency_key,
		        secret_sync_target_order, secret_sync_order_from_event)
		VALUES ($1, 'secret.sync.fresh', 'secret.sync:fresh', $2, 'migration-0153:third', 100, true)
		RETURNING id`, tenantA,
		migration0153SecretSyncPayload("sync-a-ci-third", "fresh", "OTHER", "binding:third")).Scan(&thirdOutbox); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO secret_sync_jobs
		       (tenant_id, tenant_epoch, id, secret_name, secret_version, target, remote_key,
		        value_digest, status, outbox_id, target_order, idempotency_key, request_binding,
		        requested_at, updated_at)
		VALUES ($1, (SELECT epoch_id::text FROM application_secret_tenant_epochs WHERE tenant_id = $1),
		        'sync-a-ci-third', 'migration/secret', 3, 'fresh', 'OTHER', $2,
		        'pending', $3, 100, 'migration-0153:third', 'binding:third', now(), now())`,
		tenantA, strings.Repeat("b", 64), thirdOutbox); err != nil {
		t.Fatalf("old-writer insert after 0153: %v", err)
	}
	var thirdOrder int64
	if err := pool.QueryRow(ctx,
		`SELECT target_order FROM secret_sync_jobs WHERE tenant_id = $1 AND id = 'sync-a-ci-third'`, tenantA).Scan(&thirdOrder); err != nil {
		t.Fatal(err)
	}
	if thirdOrder != 100 {
		t.Fatalf("event target order=%d, want 100", thirdOrder)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE secret_sync_jobs SET target_order = 99 WHERE tenant_id = $1 AND id = 'sync-a-ci-third'`, tenantA); err == nil {
		t.Fatal("0153 allowed target-order mutation")
	}
	if _, err := pool.Exec(ctx,
		`UPDATE outbox SET secret_sync_target_order = 99 WHERE id = $1`, thirdOutbox); err == nil {
		t.Fatal("0153 allowed retained outbox target-order mutation")
	}
	var fourthOutbox int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO outbox
		       (tenant_id, destination, effect_lane, payload, idempotency_key,
		        secret_sync_target_order, secret_sync_order_from_event)
		VALUES ($1, 'secret.sync.fresh', 'secret.sync:fresh', $2, 'migration-0153:fourth', 101, true)
		RETURNING id`, tenantA,
		migration0153SecretSyncPayload("sync-a-ci-fourth", "fresh", "FINAL", "binding:fourth")).Scan(&fourthOutbox); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO secret_sync_jobs
		       (tenant_id, tenant_epoch, id, secret_name, secret_version, target, remote_key,
		        value_digest, status, outbox_id, target_order, idempotency_key,
		        request_binding, requested_at, updated_at)
		VALUES ($1, (SELECT epoch_id::text FROM application_secret_tenant_epochs WHERE tenant_id = $1),
		        'sync-a-ci-fourth', 'migration/secret', 4, 'fresh', 'FINAL', $2,
		        'pending', $3, 101, 'migration-0153:fourth', 'binding:fourth', now(), now())`,
		tenantA, strings.Repeat("c", 64), fourthOutbox); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE projection_checkpoint SET applied_seq = 101, updated_at = now() WHERE id = 1`); err != nil {
		t.Fatal(err)
	}

	// This is the old worker's claim shape: it knows nothing about target_order.
	// The DB trigger skips a successor while its predecessor is pending, but lets
	// another target progress.
	claim := func(id int64) int64 {
		t.Helper()
		tag, err := pool.Exec(ctx,
			`UPDATE outbox SET status = 'processing', worker_id = 'old-worker', lease_until = now() + interval '1 minute'
			  WHERE id = $1 AND status = 'pending'`, id)
		if err != nil {
			t.Fatalf("old-style claim %d: %v", id, err)
		}
		return tag.RowsAffected()
	}
	if got := claim(fourthOutbox); got != 0 {
		t.Fatalf("old worker claimed blocked same-target successor: rows=%d", got)
	}
	var blockedAttempts int
	if err := pool.QueryRow(ctx, `SELECT attempts FROM outbox WHERE id = $1`, fourthOutbox).Scan(&blockedAttempts); err != nil {
		t.Fatal(err)
	}
	if blockedAttempts != 0 {
		t.Fatalf("blocked old-style claim consumed attempts=%d, want 0", blockedAttempts)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE outbox SET status = 'failed' WHERE id = $1`, thirdOutbox); err == nil {
		t.Fatal("0153 retired a pending outbox before its domain job became terminal")
	}
	forgedTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forgedTx.Exec(ctx, `SET LOCAL ROLE trstctl_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := forgedTx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, tenantA); err != nil {
		t.Fatal(err)
	}
	_, forgedErr := forgedTx.Exec(ctx, `
		UPDATE secret_sync_jobs
		   SET status = 'failed', attempts = 1, last_error = 'forged', updated_at = now(),
		       terminal_event_id = 'secret-sync-forged',
		       terminal_event_type = 'secret.sync.failed', terminal_event_sequence = 999,
		       terminal_event_digest = $2, terminal_event_from_event = true
		 WHERE tenant_id = $1 AND id = 'sync-a-ci-third'`, tenantA, strings.Repeat("e", 64))
	_ = forgedTx.Rollback(ctx)
	if forgedErr == nil {
		t.Fatal("0153 let the application role forge terminal event evidence with a custom tenant GUC")
	}
	authorityTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authorityTx.Exec(ctx, `
		UPDATE outbox
		   SET secret_sync_receiver_effect_state = 'effect_possible',
		       secret_sync_receiver_io_starts = 1
		 WHERE id = $1`, thirdOutbox); err != nil {
		t.Fatal(err)
	}
	if _, err := authorityTx.Exec(ctx, `
		UPDATE outbox SET secret_sync_receiver_io_starts = 2 WHERE id = $1`, thirdOutbox); err != nil {
		t.Fatal(err)
	}
	if _, err := authorityTx.Exec(ctx, `
		UPDATE outbox
		   SET secret_sync_receiver_effect_state = 'failure_authorized',
		       secret_sync_failure_detail = 'unsafe multi-generation failure',
		       secret_sync_failure_attempts = 2
		 WHERE id = $1`, thirdOutbox); err == nil {
		t.Fatal("0153 allowed effect_possible count 2 to authorize failure")
	}
	_ = authorityTx.Rollback(ctx)
	if _, err := pool.Exec(ctx, `
		UPDATE outbox
		   SET secret_sync_receiver_effect_state = 'failure_authorized',
		       secret_sync_failure_detail = 'terminal fixture',
		       secret_sync_failure_attempts = 1
		 WHERE id = $1`, thirdOutbox); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE secret_sync_jobs
		    SET status = 'failed', attempts = 1, last_error = 'terminal fixture',
		        updated_at = now(),
		        terminal_event_id = 'secret-sync-failed-fixture',
		        terminal_event_type = 'secret.sync.failed',
		        terminal_event_sequence = 1000,
		        terminal_event_digest = $2,
		        terminal_event_from_event = true
		  WHERE tenant_id = $1 AND id = 'sync-a-ci-third'`, tenantA, strings.Repeat("f", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE outbox SET status = 'failed' WHERE id = $1`, thirdOutbox); err != nil {
		t.Fatal(err)
	}
	if got := claim(fourthOutbox); got != 1 {
		t.Fatalf("terminal predecessor did not release successor: rows=%d", got)
	}
	for _, changedStatus := range []string{"pending", "processing", "delivered"} {
		if _, err := pool.Exec(ctx,
			`UPDATE outbox SET status = $2 WHERE id = $1`, thirdOutbox, changedStatus); err == nil {
			t.Fatalf("0153 allowed terminal secret-sync outbox status change to %s", changedStatus)
		}
	}
	for _, changedStatus := range []string{"pending", "delivered"} {
		if _, err := pool.Exec(ctx,
			`UPDATE secret_sync_jobs SET status = $2 WHERE tenant_id = $1 AND id = 'sync-a-ci-first'`,
			tenantA, changedStatus); err == nil {
			t.Fatalf("0153 allowed failed secret-sync job status change to %s", changedStatus)
		}
	}
	if _, err := pool.Exec(ctx,
		`UPDATE secret_sync_jobs SET status = 'failed' WHERE tenant_id = $1 AND id = 'sync-a-ci-first'`, tenantA); err != nil {
		t.Fatalf("0153 rejected same-status failed job update: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE secret_sync_jobs SET attempts = attempts + 1
		  WHERE tenant_id = $1 AND id = 'sync-a-ci-first'`, tenantA); err == nil {
		t.Fatal("0153 allowed terminal secret-sync evidence mutation")
	}
	if _, err := pool.Exec(ctx,
		`UPDATE secret_sync_jobs SET terminal_event_digest = $2
		  WHERE tenant_id = $1 AND id = 'sync-a-ci-first'`, tenantA, strings.Repeat("0", 64)); err == nil {
		t.Fatal("0153 allowed terminal secret-sync receipt mutation")
	}
}

func migration0153SecretSyncPayload(id, target, key, binding string) []byte {
	return []byte(fmt.Sprintf(
		`{"id":%q,"key":%q,"target":%q,"request_binding":%q,"sealed":"c2VhbGVk"}`,
		id, key, target, binding,
	))
}

func TestMigration0153RefusesPreexistingSecretSyncClaim(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 153)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh 0153 claim database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `
		INSERT INTO outbox
		       (tenant_id, destination, payload, idempotency_key, status, worker_id, lease_until)
		VALUES ($1, 'secret.sync.ci', $2, 'migration-0153-processing', 'processing',
		        'pre-migration-worker', now() + interval '1 minute')`,
		tenantA, []byte(`{"sealed":"ambiguous"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, target.body); err == nil || !strings.Contains(err.Error(), "zero runnable pending or processing secret.sync outbox rows") {
		t.Fatalf("0153 processing-row migration error=%v, want explicit fail-closed refusal", err)
	}
	var exists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
		    SELECT 1 FROM information_schema.columns
		     WHERE table_name = 'secret_sync_jobs' AND column_name = 'target_order'
		)`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("failed 0153 migration committed a partial target_order schema")
	}
}

func seedMigration0153SecretSyncPair(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	id, target, jobStatus, outboxStatus string, attempts int,
) int64 {
	t.Helper()
	var outboxID int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO outbox
		       (tenant_id, destination, effect_lane, payload, idempotency_key,
		        status, attempts, delivered_at)
		VALUES ($1, 'secret.sync.' || $2, 'secret.sync:' || $2, $3, $4, $5, $6,
		        CASE WHEN $5 = 'delivered' THEN now() ELSE NULL END)
		RETURNING id`, tenantA, target,
		migration0153SecretSyncPayload(id, target, "TOKEN", "binding:"+id),
		"migration-0153:"+id, outboxStatus, attempts).Scan(&outboxID); err != nil {
		t.Fatalf("seed 0153 outbox %s: %v", id, err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO secret_sync_jobs
		       (tenant_id, id, secret_name, secret_version, target, remote_key,
		        value_digest, status, outbox_id, attempts, idempotency_key,
		        request_binding, requested_at, updated_at, delivered_at, last_error)
		VALUES ($1, $2, 'migration/secret', 1, $3, 'TOKEN', $4, $5, $6, $7,
		        $8, $9, now(), now(), CASE WHEN $5 = 'delivered' THEN now() ELSE NULL END,
		        CASE WHEN $5 = 'failed' THEN 'legacy receiver failure' ELSE '' END)`,
		tenantA, id, target, strings.Repeat("d", 64), jobStatus, outboxID, attempts,
		"migration-0153:"+id, "binding:"+id); err != nil {
		t.Fatalf("seed 0153 job %s: %v", id, err)
	}
	return outboxID
}

func TestMigration0153RefusesUnsafeInheritedSecretSyncState(t *testing.T) {
	cases := []struct {
		name    string
		want    string
		prepare func(*testing.T, context.Context, *pgxpool.Pool)
	}{
		{
			name: "multiple runnable commands",
			want: "zero runnable pending or processing secret.sync outbox rows",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				seedMigration0153SecretSyncPair(t, ctx, pool, "multiple-first", "ci", "pending", "pending", 0)
				seedMigration0153SecretSyncPair(t, ctx, pool, "multiple-second", "ci", "pending", "pending", 0)
			},
		},
		{
			name: "runnable command already overtaken",
			want: "zero runnable pending or processing secret.sync outbox rows",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				seedMigration0153SecretSyncPair(t, ctx, pool, "inversion-older", "ci", "pending", "pending", 0)
				seedMigration0153SecretSyncPair(t, ctx, pool, "inversion-newer", "ci", "delivered", "delivered", 1)
			},
		},
		{
			name: "higher-id runnable may precede lower-id delivery",
			want: "zero runnable pending or processing secret.sync outbox rows",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				seedMigration0153SecretSyncPair(t, ctx, pool, "ambiguous-lower", "ci", "delivered", "delivered", 1)
				seedMigration0153SecretSyncPair(t, ctx, pool, "ambiguous-higher", "ci", "pending", "pending", 0)
			},
		},
		{
			name: "active compatibility row has no job",
			want: "zero runnable pending or processing secret.sync outbox rows",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				if _, err := pool.Exec(ctx, `
					INSERT INTO outbox (tenant_id, destination, payload, idempotency_key)
					VALUES ($1, 'secret.sync.ci', $2, 'migration-0153-orphan')`,
					tenantA, []byte(`{"sealed":"orphan"}`)); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "terminal compatibility row has no job",
			want: "outbox row without a projected job",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				if _, err := pool.Exec(ctx, `
					INSERT INTO outbox
					       (tenant_id, destination, payload, idempotency_key, status, attempts, delivered_at)
					VALUES ($1, 'secret.sync.ci', $2, 'migration-0153-terminal-orphan',
					        'delivered', 1, now())`,
					tenantA, []byte(`{"sealed":"orphan"}`)); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "pending job has terminal outbox",
			want: "zero pending secret-sync commands",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				seedMigration0153SecretSyncPair(t, ctx, pool, "mismatch", "ci", "pending", "delivered", 1)
			},
		},
		{
			name: "terminal job lost retained outbox",
			want: "job/outbox state mismatch",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				outboxID := seedMigration0153SecretSyncPair(t, ctx, pool, "missing-outbox", "ci", "delivered", "delivered", 1)
				if _, err := pool.Exec(ctx, `DELETE FROM outbox WHERE id = $1`, outboxID); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "outbox receiver key differs from job",
			want: "malformed or job-mismatched outbox command",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				outboxID := seedMigration0153SecretSyncPair(t, ctx, pool, "key-drift", "ci", "failed", "failed", 1)
				if _, err := pool.Exec(ctx,
					`UPDATE outbox SET idempotency_key = 'migration-0153:different' WHERE id = $1`, outboxID); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "payload binding differs from job",
			want: "malformed or job-mismatched outbox command",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				outboxID := seedMigration0153SecretSyncPair(t, ctx, pool, "payload-drift", "ci", "failed", "failed", 1)
				if _, err := pool.Exec(ctx, `UPDATE outbox SET payload = $2 WHERE id = $1`, outboxID,
					migration0153SecretSyncPayload("wrong-id", "ci", "TOKEN", "binding:payload-drift")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "payload is malformed",
			want: "malformed or job-mismatched outbox command",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				outboxID := seedMigration0153SecretSyncPair(t, ctx, pool, "malformed", "ci", "failed", "failed", 1)
				if _, err := pool.Exec(ctx, `UPDATE outbox SET payload = $2 WHERE id = $1`, outboxID, []byte("not-json")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "duplicate receiver idempotency key",
			want: "duplicate secret-sync outbox receiver key",
			prepare: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
				for _, target := range []string{"ci", "vault"} {
					id := "duplicate-" + target
					outboxID := seedMigration0153SecretSyncPair(
						t, ctx, pool, id, target, "delivered", "delivered", 1)
					if _, err := pool.Exec(ctx, `
						UPDATE outbox
						   SET idempotency_key = 'migration-0153:duplicate'
						 WHERE id = $1`, outboxID); err != nil {
						t.Fatal(err)
					}
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			prefix, target := splitMigrationsAtVersion(t, 153)
			dsn := createFreshMigrationDatabase(t)
			pool, err := pgxpool.New(ctx, dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			applyMigrationFiles(t, ctx, pool, prefix)
			tc.prepare(t, ctx, pool)
			if _, err := pool.Exec(ctx, target.body); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("0153 error=%v, want %q", err, tc.want)
			}
		})
	}
}

func TestMigration0171AddsServiceCertificateStorageWithoutOpeningVocabulary(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 171)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	id := uuid(tenantA, 171)
	if _, err := pool.Exec(ctx,
		`INSERT INTO certificates (id, tenant_id, subject, sans, fingerprint)
		 VALUES ($1, $2, 'CN=sds', ARRAY['sds.example.test']::text[], 'fp-sds')`, id, tenantA); err != nil {
		t.Fatal(err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if _, err := pool.Exec(ctx,
		`UPDATE certificates SET key_storage = 'service' WHERE tenant_id = $1 AND id = $2`, tenantA, id); err != nil {
		t.Fatalf("0171 does not accept the service storage locus: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE certificates SET key_storage = 'somewhere' WHERE tenant_id = $1 AND id = $2`, tenantA, id); err == nil {
		t.Fatal("0171 accepted an unknown certificate storage locus")
	}
}

func TestMigration0153AcceptsTerminalRowsAndBlocksAmbiguousPredecessor(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 153)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	singleStartOutbox := seedMigration0153SecretSyncPair(t, ctx, pool,
		"single-start-delivered", "ci", "delivered", "delivered", 1)
	multiStartOutbox := seedMigration0153SecretSyncPair(t, ctx, pool,
		"multi-start-delivered", "vault", "delivered", "delivered", 2)
	failedOutbox := seedMigration0153SecretSyncPair(t, ctx, pool,
		"offline-disabled-handler-complete", "airgap", "failed", "delivered", 1)

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	for _, check := range []struct {
		name       string
		outboxID   int64
		wantStarts int64
	}{
		{name: "single-start delivered", outboxID: singleStartOutbox, wantStarts: 1},
		{name: "multi-start delivered", outboxID: multiStartOutbox, wantStarts: 2},
		{name: "failed", outboxID: failedOutbox, wantStarts: 1},
	} {
		var state, detail string
		var starts int64
		var failureAttempts int
		if err := pool.QueryRow(ctx, `
			SELECT secret_sync_receiver_effect_state, secret_sync_receiver_io_starts,
			       secret_sync_failure_detail, secret_sync_failure_attempts
			  FROM outbox WHERE id = $1`, check.outboxID).Scan(
			&state, &starts, &detail, &failureAttempts); err != nil {
			t.Fatalf("read %s receiver authority: %v", check.name, err)
		}
		if state != "effect_possible" || starts != check.wantStarts || detail != "" || failureAttempts != 0 {
			t.Fatalf("%s receiver authority=(%q,%d,%q,%d), want conservative effect_possible/%d",
				check.name, state, starts, detail, failureAttempts, check.wantStarts)
		}
	}

	type successor struct {
		id        string
		target    string
		order     int64
		wantClaim int64
	}
	for _, candidate := range []successor{
		{id: "after-single-start", target: "ci", order: 200, wantClaim: 1},
		{id: "after-multi-start", target: "vault", order: 201, wantClaim: 0},
		{id: "after-failed", target: "airgap", order: 202, wantClaim: 0},
	} {
		var outboxID int64
		if err := pool.QueryRow(ctx, `
			INSERT INTO outbox
			       (tenant_id, destination, effect_lane, payload, idempotency_key,
			        secret_sync_target_order, secret_sync_order_from_event)
			VALUES ($1, 'secret.sync.' || $2, 'secret.sync:' || $2, $3, $4, $5, true)
			RETURNING id`, tenantA, candidate.target,
			migration0153SecretSyncPayload(candidate.id, candidate.target, "TOKEN", "binding:"+candidate.id),
			"migration-0153:"+candidate.id, candidate.order).Scan(&outboxID); err != nil {
			t.Fatalf("insert %s outbox: %v", candidate.id, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO secret_sync_jobs
			       (tenant_id, tenant_epoch, id, secret_name, secret_version, target, remote_key,
			        value_digest, status, outbox_id, target_order, idempotency_key,
			        request_binding, requested_at, updated_at)
			VALUES ($1, (SELECT epoch_id::text FROM application_secret_tenant_epochs WHERE tenant_id = $1),
			        $2, 'migration/secret', 2, $3, 'TOKEN', $4, 'pending', $5, $6, $7,
			        $8, now(), now())`, tenantA, candidate.id, candidate.target,
			strings.Repeat("e", 64), outboxID, candidate.order,
			"migration-0153:"+candidate.id, "binding:"+candidate.id); err != nil {
			t.Fatalf("insert %s job: %v", candidate.id, err)
		}
		if _, err := pool.Exec(ctx,
			`UPDATE projection_checkpoint SET applied_seq = GREATEST(applied_seq, $1), updated_at = now() WHERE id = 1`,
			candidate.order); err != nil {
			t.Fatal(err)
		}
		tag, err := pool.Exec(ctx, `
			UPDATE outbox
			   SET status = 'processing', worker_id = 'migration-claim',
			       lease_until = now() + interval '1 minute'
			 WHERE id = $1 AND status = 'pending'`, outboxID)
		if err != nil {
			t.Fatalf("claim %s: %v", candidate.id, err)
		}
		if tag.RowsAffected() != candidate.wantClaim {
			t.Fatalf("claim %s rows=%d, want %d", candidate.id, tag.RowsAffected(), candidate.wantClaim)
		}
	}
}

func TestMigration0153AcceptsAndRetiresTerminalCleanupCrashRowsAUD109(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 153)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	// Both rows have immutable terminal domain evidence, but the old process died
	// before its generic outbox finalizer changed pending to delivered. They share
	// one target so cleanup of either row also proves that zero-I/O retirement does
	// not wait behind the other row's intentionally conservative FIFO ambiguity.
	first := seedMigration0153SecretSyncPair(t, ctx, pool,
		"terminal-cleanup-first", "airgap", "failed", "pending", 1)
	second := seedMigration0153SecretSyncPair(t, ctx, pool,
		"terminal-cleanup-second", "airgap", "failed", "pending", 1)

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	for _, outboxID := range []int64{first, second} {
		tag, err := pool.Exec(ctx, `
			UPDATE outbox
			   SET status = 'processing', attempts = attempts + 1,
			       worker_id = 'migration-cleanup', lease_until = now() + interval '1 minute'
			 WHERE id = $1 AND status = 'pending'`, outboxID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("claim terminal cleanup %d = (%d, %v), want one zero-I/O claim",
				outboxID, tag.RowsAffected(), err)
		}
		tag, err = pool.Exec(ctx, `
			UPDATE outbox
			   SET status = 'delivered', delivered_at = now(),
			       worker_id = NULL, lease_until = NULL
			 WHERE id = $1 AND status = 'processing' AND worker_id = 'migration-cleanup'`, outboxID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("retire terminal cleanup %d = (%d, %v), want one zero-I/O finalization",
				outboxID, tag.RowsAffected(), err)
		}
		var status, effectState, failureDetail string
		var starts int64
		var failureAttempts int
		if err := pool.QueryRow(ctx, `
			SELECT status, secret_sync_receiver_effect_state,
			       secret_sync_receiver_io_starts, secret_sync_failure_detail,
			       secret_sync_failure_attempts
			  FROM outbox WHERE id = $1`, outboxID).Scan(
			&status, &effectState, &starts, &failureDetail, &failureAttempts); err != nil {
			t.Fatal(err)
		}
		if status != "delivered" || effectState != "effect_possible" ||
			starts != 1 || failureDetail != "" || failureAttempts != 0 {
			t.Fatalf("terminal cleanup %d authority=(%q,%q,%d,%q,%d), want retired but ambiguous legacy evidence",
				outboxID, status, effectState, starts, failureDetail, failureAttempts)
		}
	}
}

func testMigration0137RelayExternalPollers(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 137)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	for index, tenantID := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)`, tenantID, fmt.Sprintf("relay-migration-%d", index)); err != nil {
			t.Fatalf("seed tenant %s: %v", tenantID, err)
		}
	}
	const agentID = "99999999-9999-9999-9999-999999999999"
	if _, err := pool.Exec(ctx, `
		INSERT INTO outbox
		       (tenant_id, destination, payload, idempotency_key, status,
		        claimed_by_agent_id, claim_expires_at, claim_completed_at)
		VALUES ($1, 'cmdb.sync', '{}'::bytea, 'pre-0137-split', 'pending',
		        $2::uuid, '2026-08-10T04:00:00Z'::timestamptz, '2026-08-10T03:00:00Z'::timestamptz)`,
		tenantA, agentID); err != nil {
		t.Fatalf("seed split outbox row: %v", err)
	}
	for _, row := range []struct {
		tenantID, tokenRef string
	}{
		{tenantA, "env:LEGACY_TOKEN"},
		{tenantB, "secret://estate/token"},
	} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO cmdb_reconcile_schedules
			       (tenant_id, instance_url, token_ref, interval_seconds, enabled, execution)
			VALUES ($1, 'https://now.example', $2, 3600, true, 'control_plane')`, row.tenantID, row.tokenRef); err != nil {
			t.Fatalf("seed CMDB schedule %s: %v", row.tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO mdm_poll_schedules
			       (tenant_id, mdm, base_url, token_ref, interval_seconds, enabled, execution)
			VALUES ($1, 'intune', 'https://graph.example', $2, 3600, true, 'control_plane')`, row.tenantID, row.tokenRef); err != nil {
			t.Fatalf("seed MDM schedule %s: %v", row.tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO ticket_intake_schedules
			       (tenant_id, system, instance_url, token_ref, sn_table,
			        subject_field, profile_field, interval_seconds, enabled)
			VALUES ($1, 'servicenow', 'https://now.example', $2, 'incident',
			        'u_subject', 'u_profile', 3600, true)`, row.tenantID, row.tokenRef); err != nil {
			t.Fatalf("seed ticket schedule %s: %v", row.tenantID, err)
		}
	}

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	var status string
	var deliveredAt, completedAt string
	if err := pool.QueryRow(ctx, `
		SELECT status, delivered_at::text, claim_completed_at::text
		  FROM outbox WHERE tenant_id = $1 AND idempotency_key = 'pre-0137-split'`, tenantA).
		Scan(&status, &deliveredAt, &completedAt); err != nil {
		t.Fatalf("inspect repaired outbox row: %v", err)
	}
	if status != "delivered" || deliveredAt == "" || deliveredAt != completedAt {
		t.Fatalf("split row repair status=%q delivered=%q completed=%q", status, deliveredAt, completedAt)
	}

	for _, table := range []string{"cmdb_reconcile_schedules", "mdm_poll_schedules"} {
		for _, row := range []struct {
			tenantID    string
			wantEnabled bool
		}{
			{tenantA, false},
			{tenantB, true},
		} {
			var execution, lastError string
			var enabled bool
			query := fmt.Sprintf(`SELECT execution, enabled, last_error FROM %s WHERE tenant_id = $1`, table) // #nosec G201 -- closed test table list above
			if err := pool.QueryRow(ctx, query, row.tenantID).Scan(&execution, &enabled, &lastError); err != nil {
				t.Fatalf("inspect %s/%s: %v", table, row.tenantID, err)
			}
			if execution != "relay" || enabled != row.wantEnabled || (!row.wantEnabled && !strings.Contains(lastError, "secret://")) {
				t.Fatalf("%s/%s execution=%q enabled=%t error=%q", table, row.tenantID, execution, enabled, lastError)
			}
		}
	}
	for _, row := range []struct {
		tenantID    string
		wantEnabled bool
	}{
		{tenantA, false},
		{tenantB, true},
	} {
		var enabled bool
		var lastError string
		if err := pool.QueryRow(ctx, `SELECT enabled, last_error FROM ticket_intake_schedules WHERE tenant_id = $1`, row.tenantID).
			Scan(&enabled, &lastError); err != nil {
			t.Fatalf("inspect ticket schedule %s: %v", row.tenantID, err)
		}
		if enabled != row.wantEnabled || (!row.wantEnabled && !strings.Contains(lastError, "secret://")) {
			t.Fatalf("ticket/%s enabled=%t error=%q", row.tenantID, enabled, lastError)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_poll_schedules SET execution = 'control_plane' WHERE tenant_id = $1`, tenantB); err == nil {
		t.Fatal("0137 relay-only MDM constraint accepted control_plane")
	}
	var sourceEventColumn bool
	if err := pool.QueryRow(ctx, `
		SELECT count(*) = 1 FROM information_schema.columns
		 WHERE table_schema = 'public' AND table_name = 'owner_ownership_conflicts' AND column_name = 'source_event_id'`).
		Scan(&sourceEventColumn); err != nil || !sourceEventColumn {
		t.Fatalf("source_event_id column present=%t err=%v", sourceEventColumn, err)
	}
}

func testMigration0136FleetReissuanceCursorDefaults(t *testing.T) {
	stable := `
		SELECT id::text, tenant_id::text, issuer_id::text, status, phase, reason,
		       batch_size::text, connector, target, graph_impact::text,
		       affected_identity_ids::text, replacement_identity_ids::text,
		       revoked_identity_ids::text, connector_delivery_ids::text,
		       batches::text, health_gates::text, failed_targets::text,
		       rollback_refs::text, evidence_bundle_format, evidence_bundle,
		       idempotency_key, created_by, created_at::text, updated_at::text
		  FROM incident_fleet_reissuance_runs
		 ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 136, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `
					INSERT INTO incident_fleet_reissuance_runs
					       (id, tenant_id, issuer_id, status, phase, reason,
					        batch_size, connector, target, graph_impact,
					        affected_identity_ids, batches, health_gates,
					        rollback_refs, idempotency_key, created_by,
					        created_at, updated_at)
					VALUES ($1, $2, $3, 'running', 'canary_waiting_verification',
					        'pre-0136 compromised issuer', 1, 'nginx', 'edge/prod',
					        '{"affected":1}'::jsonb, ARRAY[$4],
					        '[{"index":1,"status":"planned"}]'::jsonb,
					        '[{"name":"replacement deployment","status":"not_evaluated"}]'::jsonb,
					        ARRAY['restore:edge'], $5, 'migration-harness',
					        '2026-08-09T10:00:00Z'::timestamptz,
					        '2026-08-09T10:01:00Z'::timestamptz)`,
					uuid(tenantID, 13600+index), tenantID, uuid(tenantID, 13610+index),
					uuid(tenantID, 13620+index), fmt.Sprintf("pre-0136-%d", index)); err != nil {
					t.Fatalf("seed pre-0136 fleet run %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var cursorOK, haltOK, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(next_batch_index = 1),
				       bool_and(halted_reason = ''),
				       bool_and(next_batch_index IS NOT NULL AND halted_reason IS NOT NULL)
				  FROM incident_fleet_reissuance_runs`).Scan(&rows, &cursorOK, &haltOK, &nonnull); err != nil {
				t.Fatalf("inspect 0136 fleet cursor defaults: %v", err)
			}
			if rows != want || !cursorOK || !haltOK || !nonnull {
				t.Fatalf("0136 defaults rows=%d want=%d cursor=%t halt=%t nonnull=%t",
					rows, want, cursorOK, haltOK, nonnull)
			}
		})
}

func testMigration0094CryptoAssetProjectionOrderDefaults(t *testing.T) {
	stable := `
		SELECT id::text, tenant_id::text, signature, kind, location, algorithm,
		       key_bits::text, protocol, cipher, library, strength,
		       quantum_vulnerable::text, out_of_policy::text, reasons::text, created_at::text
		  FROM crypto_assets
		 ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 94, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `
					INSERT INTO crypto_assets
					       (id, tenant_id, signature, kind, location, protocol, strength,
					        quantum_vulnerable, out_of_policy, reasons, created_at)
					VALUES ($1, $2, $3, 'host-config', $4, 'TLSv1.0', 'weak', true, true,
					        ARRAY['legacy protocol'], '2026-07-31T00:00:00Z'::timestamptz)`,
					uuid(tenantID, 9400+index), tenantID, "host-config|edge-"+tenantID+"|TLSv1.0",
					"edge-"+tenantID); err != nil {
					t.Fatalf("seed pre-0094 crypto asset %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, beforeCount int) {
			var rows int
			var zeroSequence, active bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(event_sequence = 0), bool_and(is_active)
				  FROM crypto_assets`).Scan(&rows, &zeroSequence, &active); err != nil {
				t.Fatalf("inspect 0094 crypto-asset defaults: %v", err)
			}
			if rows != beforeCount || !zeroSequence || !active {
				t.Fatalf("0094 defaults mismatch: rows=%d want=%d zero_sequence=%t active=%t",
					rows, beforeCount, zeroSequence, active)
			}
		})
}

func testMigration0072ConnectorTargetRevisionBackfill(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 72)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	for index, tenantID := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO deployment_targets (id, tenant_id, name, type, config, created_at)
			VALUES ($1, $2, $3, 'kubernetes', $4::jsonb, $5::timestamptz)`,
			uuid(tenantID, 7200+index), tenantID, "edge-"+tenantID,
			fmt.Sprintf(`{"namespace":"tenant-%d"}`, index),
			fmt.Sprintf("2026-02-0%dT03:04:05Z", index+1)); err != nil {
			t.Fatalf("seed pre-0072 deployment target %s: %v", tenantID, err)
		}
	}
	stable := `
		SELECT id::text, tenant_id::text, name, type, config::text, created_at::text
		  FROM deployment_targets
		 ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0072 changed existing target content: count %d/%d checksum %s/%s",
			beforeCount, afterCount, beforeChecksum, afterChecksum)
	}

	var revisions int
	var targetIDs, names, types, configs, enabled, created bool
	if err := pool.QueryRow(ctx, `
		SELECT count(*),
		       bool_and(r.revision_id = 'legacy:' || t.id::text),
		       bool_and(r.name = t.name),
		       bool_and(r.type = t.type),
		       bool_and(r.config = t.config),
		       bool_and(r.enabled AND t.enabled),
		       bool_and(r.created_at = t.created_at)
		  FROM deployment_targets t
		  JOIN deployment_target_revisions r
		    ON r.tenant_id = t.tenant_id AND r.target_id = t.id AND r.revision_id = t.revision_id`).
		Scan(&revisions, &targetIDs, &names, &types, &configs, &enabled, &created); err != nil {
		t.Fatalf("inspect 0072 revision backfill: %v", err)
	}
	if revisions != beforeCount || !targetIDs || !names || !types || !configs || !enabled || !created {
		t.Fatalf("0072 revision backfill mismatch: rows=%d want=%d id=%t name=%t type=%t config=%t enabled=%t created=%t",
			revisions, beforeCount, targetIDs, names, types, configs, enabled, created)
	}
}

func testMigration0075DynamicSecretPreparationDefault(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 75)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	for index, tenantID := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO dynamic_secret_leases
			       (tenant_id, id, idempotency_key, provider, role, backend_ref,
			        sealed_credential, state, issue_outbox_id, issued_at, expires_at,
			        hard_expires_at, updated_at)
			VALUES ($1, $2, $3, 'postgresql', 'reader', '', ''::bytea, 'pending', $4,
			        '2026-03-01T00:00:00Z'::timestamptz,
			        '2026-03-01T00:10:00Z'::timestamptz,
			        '2026-03-01T00:20:00Z'::timestamptz,
			        '2026-03-01T00:00:00Z'::timestamptz)`,
			tenantID, fmt.Sprintf("lease-%d", index), fmt.Sprintf("lease-idem-%d", index), 7500+index); err != nil {
			t.Fatalf("seed pre-0075 dynamic lease %s: %v", tenantID, err)
		}
	}
	stable := `
		SELECT tenant_id::text, id, idempotency_key, provider, role, backend_ref,
		       encode(sealed_credential, 'hex'), state, issue_outbox_id::text,
		       issued_at::text, expires_at::text, hard_expires_at::text, updated_at::text
		  FROM dynamic_secret_leases
		 ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0075 changed existing lease content: count %d/%d checksum %s/%s",
			beforeCount, afterCount, beforeChecksum, afterChecksum)
	}
	var rows int
	var empty, nonnull bool
	if err := pool.QueryRow(ctx, `
		SELECT count(*), bool_and(octet_length(sealed_preparation) = 0),
		       bool_and(sealed_preparation IS NOT NULL)
		  FROM dynamic_secret_leases`).Scan(&rows, &empty, &nonnull); err != nil {
		t.Fatalf("inspect 0075 sealed preparation backfill: %v", err)
	}
	if rows != beforeCount || !empty || !nonnull {
		t.Fatalf("0075 preparation default mismatch: rows=%d want=%d empty=%t nonnull=%t",
			rows, beforeCount, empty, nonnull)
	}
}

// runPopulatedDefaultMigrationHarness applies exactly migrations 1..N-1,
// inserts real multi-tenant rows in the historical shape, fingerprints every
// pre-existing column named by stableProjection, applies only N, and proves N
// neither drops nor rewrites that content before checking its filled defaults.
func runPopulatedDefaultMigrationHarness(
	t *testing.T,
	version int,
	stableProjection string,
	seed func(context.Context, *pgxpool.Pool),
	assertDefaults func(context.Context, *pgxpool.Pool, int),
) {
	t.Helper()
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, version)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database for %04d: %v", version, err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	seed(ctx, pool)
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stableProjection)
	if beforeCount < 2 {
		t.Fatalf("%04d precondition: populated N-1 table has %d rows, want multi-tenant rows", version, beforeCount)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stableProjection)
	if afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("%04d changed N-1 content: count %d/%d checksum %s/%s",
			version, beforeCount, afterCount, beforeChecksum, afterChecksum)
	}
	assertDefaults(ctx, pool, beforeCount)
}

func testMigration0077IdempotencyRequestBindingDefault(t *testing.T) {
	stable := `
		SELECT tenant_id::text, key, status, encode(COALESCE(result, ''::bytea), 'hex'),
		       created_at::text, COALESCE(completed_at::text, '')
		  FROM idempotency_keys
		 ORDER BY tenant_id, key`
	runPopulatedDefaultMigrationHarness(t, 77, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `
					INSERT INTO idempotency_keys
					       (tenant_id, key, status, result, created_at, completed_at)
					VALUES ($1, $2, 'completed', $3,
					        '2026-07-01T10:00:00Z'::timestamptz,
					        '2026-07-01T10:00:01Z'::timestamptz)`,
					tenantID, fmt.Sprintf("pre-0077-key-%d", index), []byte(fmt.Sprintf("result-%d", index))); err != nil {
					t.Fatalf("seed pre-0077 idempotency row %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(request_binding = ''),
				       bool_and(request_binding IS NOT NULL)
				  FROM idempotency_keys`).Scan(&rows, &empty, &nonnull); err != nil {
				t.Fatalf("inspect 0077 request_binding default: %v", err)
			}
			if rows != want || !empty || !nonnull {
				t.Fatalf("0077 defaults rows=%d want=%d empty=%t nonnull=%t", rows, want, empty, nonnull)
			}
		})
}

func testMigration0078DynamicSecretRequestBindingDefault(t *testing.T) {
	stable := `
		SELECT tenant_id::text, id, idempotency_key, provider, role, backend_ref,
		       encode(sealed_preparation, 'hex'), encode(sealed_credential, 'hex'),
		       state, issue_outbox_id::text, revocation_status,
		       COALESCE(revoke_outbox_id::text, ''), last_error, issued_at::text,
		       expires_at::text, hard_expires_at::text, COALESCE(revoked_at::text, ''),
		       updated_at::text
		  FROM dynamic_secret_leases
		 ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 78, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				state, backendRef, credential := "pending", "", []byte{}
				if index == 1 {
					state, backendRef, credential = "active", "provider-handle-1", []byte("sealed-credential-1")
				}
				if _, err := pool.Exec(ctx, `
					INSERT INTO dynamic_secret_leases
					       (tenant_id, id, idempotency_key, provider, role, backend_ref,
					        sealed_preparation, sealed_credential, state, issue_outbox_id,
					        issued_at, expires_at, hard_expires_at, updated_at)
					VALUES ($1, $2, $3, 'postgresql', 'reader', $4, $5, $6, $7, $8,
					        '2026-07-02T10:00:00Z'::timestamptz,
					        '2026-07-02T10:30:00Z'::timestamptz,
					        '2026-07-02T11:00:00Z'::timestamptz,
					        '2026-07-02T10:00:02Z'::timestamptz)`,
					tenantID, fmt.Sprintf("pre-0078-lease-%d", index), fmt.Sprintf("pre-0078-key-%d", index),
					backendRef, []byte(fmt.Sprintf("sealed-preparation-%d", index)), credential, state, 7800+index); err != nil {
					t.Fatalf("seed pre-0078 dynamic lease %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(request_binding = ''),
				       bool_and(request_binding IS NOT NULL)
				  FROM dynamic_secret_leases`).Scan(&rows, &empty, &nonnull); err != nil {
				t.Fatalf("inspect 0078 request_binding default: %v", err)
			}
			if rows != want || !empty || !nonnull {
				t.Fatalf("0078 defaults rows=%d want=%d empty=%t nonnull=%t", rows, want, empty, nonnull)
			}
		})
}

func testMigration0079ManagedKeyRequestBindingDefault(t *testing.T) {
	stable := `
		SELECT tenant_id::text, operation_id, provider, action, key_id, algorithm,
		       status, result_key_id, encode(public_der, 'hex'), result_state,
		       outbox_id::text, last_error, created_at::text, updated_at::text
		  FROM managed_key_operations
		 ORDER BY tenant_id, operation_id`
	runPopulatedDefaultMigrationHarness(t, 79, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx,
					`INSERT INTO tenants (tenant_id, name) VALUES ($1, $2) ON CONFLICT (tenant_id) DO NOTHING`,
					tenantID, fmt.Sprintf("pre-0079-tenant-%d", index)); err != nil {
					t.Fatalf("seed pre-0079 tenant %s: %v", tenantID, err)
				}
				status, resultKeyID, resultState, publicDER := "queued", "", "", []byte{}
				if index == 1 {
					status, resultKeyID, resultState, publicDER = "completed", "key-v1", "active", []byte("public-der-1")
				}
				if _, err := pool.Exec(ctx, `
					INSERT INTO managed_key_operations
					       (tenant_id, operation_id, provider, action, key_id, algorithm,
					        status, result_key_id, public_der, result_state, outbox_id,
					        last_error, created_at, updated_at)
					VALUES ($1, $2, 'aws-kms', 'generate', '', 'ecdsa-p256',
					        $3, $4, $5, $6, $7, '',
					        '2026-07-03T10:00:00Z'::timestamptz,
					        '2026-07-03T10:00:01Z'::timestamptz)`,
					tenantID, fmt.Sprintf("pre-0079-operation-%d", index), status,
					resultKeyID, publicDER, resultState, 7900+index); err != nil {
					t.Fatalf("seed pre-0079 managed-key operation %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(request_binding = ''),
				       bool_and(request_binding IS NOT NULL)
				  FROM managed_key_operations`).Scan(&rows, &empty, &nonnull); err != nil {
				t.Fatalf("inspect 0079 request_binding default: %v", err)
			}
			if rows != want || !empty || !nonnull {
				t.Fatalf("0079 defaults rows=%d want=%d empty=%t nonnull=%t", rows, want, empty, nonnull)
			}
		})
}

func testMigration0080ExternalCARequestBindingDefaults(t *testing.T) {
	stable := `
		SELECT id::text, tenant_id::text, COALESCE(owner_id::text, ''), subject,
		       array_to_string(sans, ','), issuer, serial, fingerprint, key_algorithm,
		       COALESCE(not_before::text, ''), COALESCE(not_after::text, ''),
		       deployment_location, source, created_at::text, status,
		       COALESCE(replaces_id::text, ''), COALESCE(revoked_at::text, ''),
		       revocation_reason, COALESCE(renewed_at::text, ''),
		       COALESCE(alerted_at::text, ''), issuance_idempotency_key,
		       encode(certificate_der, 'hex')
		  FROM certificates
		 ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 80, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `
					INSERT INTO certificates
					       (id, tenant_id, subject, sans, issuer, serial, fingerprint,
					        key_algorithm, not_before, not_after, deployment_location,
					        source, created_at, status, revocation_reason,
					        issuance_idempotency_key, certificate_der)
					VALUES ($1, $2, $3, ARRAY[$4, $5]::text[], 'issuer-1', $6, $7,
					        'ecdsa-p256', '2026-07-04T10:00:00Z'::timestamptz,
					        '2026-08-04T10:00:00Z'::timestamptz, $8, 'external-ca',
					        '2026-07-04T10:00:01Z'::timestamptz, 'active', '', $9, $10)`,
					uuid(tenantID, 8000+index), tenantID, fmt.Sprintf("CN=pre-0080-%d", index),
					fmt.Sprintf("pre-0080-%d.example", index), fmt.Sprintf("alt-pre-0080-%d.example", index),
					fmt.Sprintf("serial-%d", index), fmt.Sprintf("fingerprint-%d", index),
					fmt.Sprintf("cluster-%d", index), fmt.Sprintf("issuance-key-%d", index),
					[]byte(fmt.Sprintf("certificate-der-%d", index))); err != nil {
					t.Fatalf("seed pre-0080 certificate %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var bindingsEmpty, pemEmpty, responseEmpty, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(issuance_request_binding = ''),
				       bool_and(octet_length(certificate_pem) = 0),
				       bool_and(octet_length(issuance_response) = 0),
				       bool_and(issuance_request_binding IS NOT NULL AND certificate_pem IS NOT NULL AND issuance_response IS NOT NULL)
				  FROM certificates`).Scan(&rows, &bindingsEmpty, &pemEmpty, &responseEmpty, &nonnull); err != nil {
				t.Fatalf("inspect 0080 request binding/PEM defaults: %v", err)
			}
			if rows != want || !bindingsEmpty || !pemEmpty || !responseEmpty || !nonnull {
				t.Fatalf("0080 defaults rows=%d want=%d binding_empty=%t pem_empty=%t response_empty=%t nonnull=%t",
					rows, want, bindingsEmpty, pemEmpty, responseEmpty, nonnull)
			}
		})
}

func testMigration0081DynamicSecretCommandBackfill(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 81)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	for index, tenantID := range []string{tenantA, tenantB} {
		binding := "sha256:authenticated-issue-command"
		state, backendRef, sealed := "active", "backend-ref", []byte("sealed-result")
		if index == 1 {
			binding, state, backendRef, sealed = "", "pending", "", []byte{}
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO dynamic_secret_leases
			       (tenant_id, id, idempotency_key, request_binding, provider, role,
			        backend_ref, sealed_preparation, sealed_credential, state,
			        issue_outbox_id, issued_at, expires_at, hard_expires_at, updated_at)
			VALUES ($1, $2, $3, $4, 'postgresql', 'reader', $5, ''::bytea, $6,
			        $7, $8, '2026-07-11T18:00:00Z', '2026-07-11T18:30:00Z',
			        '2026-07-11T19:00:00Z', '2026-07-11T18:00:00Z')`,
			tenantID, fmt.Sprintf("lease-%d", index), fmt.Sprintf("issue-key-%d", index), binding,
			backendRef, sealed, state, 8100+index); err != nil {
			t.Fatalf("seed pre-0081 dynamic lease %s: %v", tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO secret_sync_jobs
			       (tenant_id, id, secret_name, secret_version, target, remote_key,
			        value_digest, status, outbox_id, idempotency_key, requested_at, updated_at)
			VALUES ($1, $2, 'production/deploy', 1, 'github-actions', 'DEPLOY_TOKEN',
			        $3, 'pending', $4, $5, '2026-07-11T18:00:00Z', '2026-07-11T18:00:00Z')`,
			tenantID, fmt.Sprintf("sync-%d", index), strings.Repeat(fmt.Sprintf("%d", index+1), 64),
			8200+index, fmt.Sprintf("secret.sync.github-actions:sync-key-%d", index)); err != nil {
			t.Fatalf("seed pre-0081 sync job %s: %v", tenantID, err)
		}
	}
	stable := `
		SELECT tenant_id::text, id, idempotency_key, request_binding, provider, role,
		       backend_ref, state, issue_outbox_id::text, issued_at::text,
		       expires_at::text, hard_expires_at::text, updated_at::text
		  FROM dynamic_secret_leases
		 ORDER BY tenant_id, id`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0081 changed lease content: count %d/%d checksum %s/%s",
			beforeCount, afterCount, beforeChecksum, afterChecksum)
	}

	var operations, exactBinding, legacyBinding, statuses int
	if err := pool.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE idempotency_key = 'issue-key-0' AND request_binding = 'sha256:authenticated-issue-command'),
		       count(*) FILTER (WHERE idempotency_key = 'issue-key-1' AND request_binding = 'legacy-unbound'),
		       count(*) FILTER (WHERE (idempotency_key = 'issue-key-0' AND status = 'completed')
		                            OR (idempotency_key = 'issue-key-1' AND status = 'pending'))
		  FROM dynamic_secret_operations`).Scan(&operations, &exactBinding, &legacyBinding, &statuses); err != nil {
		t.Fatalf("inspect 0081 operation backfill: %v", err)
	}
	if operations != 2 || exactBinding != 1 || legacyBinding != 1 || statuses != 2 {
		t.Fatalf("0081 operation backfill rows=%d exact=%d legacy=%d statuses=%d", operations, exactBinding, legacyBinding, statuses)
	}
	var syncRows int
	var emptyBindings bool
	if err := pool.QueryRow(ctx,
		`SELECT count(*), bool_and(request_binding = '') FROM secret_sync_jobs`).Scan(&syncRows, &emptyBindings); err != nil {
		t.Fatalf("inspect 0081 secret-sync binding default: %v", err)
	}
	if syncRows != 2 || !emptyBindings {
		t.Fatalf("0081 secret-sync default rows=%d empty_bindings=%t", syncRows, emptyBindings)
	}
}

func testMigration0082ConnectorRightSizeOperationDefaults(t *testing.T) {
	assertMigrationUsesConcurrentIndex(t, 82, "CREATE UNIQUE INDEX CONCURRENTLY")
	stable := `
		SELECT id::text, tenant_id::text, playbook_id, target_identity_id,
		       inventory_id, status, phase, action, reason, connector, target,
		       COALESCE(outbox_id::text, ''), COALESCE(connector_delivery_id::text, ''),
		       scope_delta::text, array_to_string(evidence_refs, ','),
		       array_to_string(rollback_refs, ','), idempotency_key, created_by,
		       created_at::text, updated_at::text
		  FROM remediation_playbook_runs
		 ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 82, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for tenantIndex, tenantID := range []string{tenantA, tenantB} {
				for duplicate := 0; duplicate < 2; duplicate++ {
					row := tenantIndex*2 + duplicate
					if _, err := pool.Exec(ctx, `
						INSERT INTO remediation_playbook_runs
						       (id, tenant_id, playbook_id, target_identity_id, inventory_id,
						        status, phase, action, reason, connector, target, outbox_id,
						        connector_delivery_id, scope_delta, evidence_refs, rollback_refs,
						        idempotency_key, created_by, created_at, updated_at)
						VALUES ($1, $2, 'nhi-right-size', $3, $4, 'queued',
						        'right_size_connector_intent_queued', 'right_size', $5,
						        'least-privilege', $6, $7, $8, $9::jsonb,
						        ARRAY[$10, $11]::text[], ARRAY[$12]::text[], $13, $14,
						        '2026-07-06T10:00:00Z'::timestamptz,
						        '2026-07-06T10:00:01Z'::timestamptz)`,
						uuid(tenantID, 8200+row), tenantID, fmt.Sprintf("identity-%d", row),
						fmt.Sprintf("identity/identity-%d", row), fmt.Sprintf("right-size reason %d", row),
						fmt.Sprintf("service-%d", row), 8200+row, uuid(tenantID, 8250+row),
						fmt.Sprintf(`{"remove_scopes":["write:%d"],"risk_score":%d}`, row, 80+row),
						"nhi_posture:CAP-POST-01", fmt.Sprintf("connector_delivery:%d", row),
						fmt.Sprintf("restore-grants-%d", row), "legacy-shared-key-"+tenantID,
						fmt.Sprintf("operator-%d", row)); err != nil {
						t.Fatalf("seed pre-0082 remediation row %s/%d: %v", tenantID, duplicate, err)
					}
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var bindingEmpty, statusZero, responseEmpty, terminalEmpty, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(request_binding = ''),
				       bool_and(initial_http_status = 0),
				       bool_and(octet_length(initial_response) = 0),
				       bool_and(terminal_reason = ''),
				       bool_and(request_binding IS NOT NULL
				                AND initial_http_status IS NOT NULL
				                AND initial_response IS NOT NULL
				                AND terminal_reason IS NOT NULL)
				  FROM remediation_playbook_runs`).Scan(
				&rows, &bindingEmpty, &statusZero, &responseEmpty, &terminalEmpty, &nonnull); err != nil {
				t.Fatalf("inspect 0082 durable-operation defaults: %v", err)
			}
			if rows != want || !bindingEmpty || !statusZero || !responseEmpty || !terminalEmpty || !nonnull {
				t.Fatalf("0082 defaults rows=%d want=%d binding=%t status=%t response=%t terminal=%t nonnull=%t",
					rows, want, bindingEmpty, statusZero, responseEmpty, terminalEmpty, nonnull)
			}
			assertIndexReady(t, ctx, pool, "remediation_playbook_runs_right_size_idempotency_idx")
		})
}

func testMigration0083OutboxEffectLaneDefault(t *testing.T) {
	assertMigrationUsesConcurrentIndex(t, 83, "CREATE INDEX CONCURRENTLY")
	stable := `
		SELECT id::text, tenant_id::text, destination, encode(payload, 'hex'),
		       idempotency_key, status, attempts::text, COALESCE(last_error, ''),
		       next_attempt_at::text, created_at::text,
		       COALESCE(delivered_at::text, ''), COALESCE(worker_id, ''),
		       COALESCE(lease_until::text, '')
		  FROM outbox
		 ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 83, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for tenantIndex, tenantID := range []string{tenantA, tenantB} {
				for rowIndex, status := range []string{"processing", "pending"} {
					row := tenantIndex*2 + rowIndex
					var workerID any
					var leaseUntil any
					if status == "processing" {
						workerID = fmt.Sprintf("worker-%d", row)
						leaseUntil = "2026-07-07T10:05:00Z"
					}
					if _, err := pool.Exec(ctx, `
						INSERT INTO outbox
						       (tenant_id, destination, payload, idempotency_key, status,
						        attempts, last_error, next_attempt_at, created_at,
						        worker_id, lease_until)
						VALUES ($1, $2, $3, $4, $5, $6, $7,
						        '2026-07-07T10:00:00Z'::timestamptz,
						        '2026-07-07T09:59:00Z'::timestamptz, $8, $9::timestamptz)`,
						tenantID, fmt.Sprintf("connector.receiver-%d", rowIndex),
						[]byte(fmt.Sprintf("payload-%d", row)), fmt.Sprintf("pre-0083-key-%d", row),
						status, row+1, fmt.Sprintf("attempt-%d", row), workerID, leaseUntil); err != nil {
						t.Fatalf("seed pre-0083 outbox row %s/%s: %v", tenantID, status, err)
					}
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(effect_lane = ''),
				       bool_and(effect_lane IS NOT NULL)
				  FROM outbox`).Scan(&rows, &empty, &nonnull); err != nil {
				t.Fatalf("inspect 0083 effect_lane default: %v", err)
			}
			if rows != want || !empty || !nonnull {
				t.Fatalf("0083 defaults rows=%d want=%d empty=%t nonnull=%t", rows, want, empty, nonnull)
			}
			assertIndexReady(t, ctx, pool, "outbox_effect_lane_processing_idx")
		})
}

func assertMigrationUsesConcurrentIndex(t *testing.T, version int, indexDDL string) {
	t.Helper()
	_, target := splitMigrationsAtVersion(t, version)
	if !target.noTx {
		t.Fatalf("%s must declare migrate: no-transaction", target.name)
	}
	if !strings.Contains(strings.ToUpper(target.body), strings.ToUpper(indexDDL)) {
		t.Fatalf("%s missing online DDL %q", target.name, indexDDL)
	}
}

func assertIndexReady(t *testing.T, ctx context.Context, pool *pgxpool.Pool, name string) {
	t.Helper()
	var valid, ready bool
	if err := pool.QueryRow(ctx, `
		SELECT i.indisvalid, i.indisready
		  FROM pg_index i
		  JOIN pg_class c ON c.oid = i.indexrelid
		 WHERE c.relname = $1`, name).Scan(&valid, &ready); err != nil {
		t.Fatalf("inspect index %s: %v", name, err)
	}
	if !valid || !ready {
		t.Fatalf("index %s valid=%t ready=%t, want true/true", name, valid, ready)
	}
}

func testMigration0089GCPWorkloadIdentityDefault(t *testing.T) {
	stable := `
		SELECT tenant_id::text, id::text, name, provider, role_arn, audience,
		       subject, target_id, array_to_string(allowed_remote_key_prefixes, ','),
		       workload_proof_ref, trust_source_id::text, enabled::text, status,
		       status_reason, created_at::text, updated_at::text
		  FROM secret_sync_workload_identity_sources
		 ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 89, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				trustID := uuid(tenantID, 8900+index)
				sourceID := uuid(tenantID, 8910+index)
				if _, err := pool.Exec(ctx, `
					INSERT INTO tenants (tenant_id, name)
					VALUES ($1, $2)
					ON CONFLICT (tenant_id) DO NOTHING`, tenantID, fmt.Sprintf("pre-0089-tenant-%d", index)); err != nil {
					t.Fatalf("seed pre-0089 tenant %s: %v", tenantID, err)
				}
				if _, err := pool.Exec(ctx, `
					INSERT INTO workload_attester_trust_sources
					       (id, tenant_id, name, method, issuer, audience, jwks,
					        enabled, created_at, updated_at)
					VALUES ($1, $2, $3, 'k8s_sat', 'https://issuer.example.test',
					        'trstctl', '{"keys":[]}'::jsonb, true,
					        '2026-07-28T10:00:00Z'::timestamptz,
					        '2026-07-28T10:00:01Z'::timestamptz)`,
					trustID, tenantID, fmt.Sprintf("pre-0089-trust-%d", index)); err != nil {
					t.Fatalf("seed pre-0089 trust source %s: %v", tenantID, err)
				}
				if _, err := pool.Exec(ctx, `
					INSERT INTO secret_sync_workload_identity_sources
					       (tenant_id, id, name, provider, role_arn, audience, subject,
					        target_id, allowed_remote_key_prefixes, workload_proof_ref,
					        trust_source_id, enabled, status, status_reason, created_at, updated_at)
					VALUES ($1, $2, $3, 'aws', $4, 'trstctl', $5, $6, ARRAY['prod/'],
					        $7, $8, true, 'ready', 'configured',
					        '2026-07-28T10:01:00Z'::timestamptz,
					        '2026-07-28T10:01:01Z'::timestamptz)`,
					tenantID, sourceID, fmt.Sprintf("pre-0089-source-%d", index),
					fmt.Sprintf("arn:aws:iam::12345678901%d:role/sync", index),
					fmt.Sprintf("system:serviceaccount:sync:worker-%d", index),
					fmt.Sprintf("aws-target-%d", index), fmt.Sprintf("secret://sync/proof-%d", index),
					trustID); err != nil {
					t.Fatalf("seed pre-0089 workload identity source %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*), bool_and(service_account = ''),
				       bool_and(service_account IS NOT NULL)
				  FROM secret_sync_workload_identity_sources`).Scan(&rows, &empty, &nonnull); err != nil {
				t.Fatalf("inspect 0089 service-account default: %v", err)
			}
			if rows != want || !empty || !nonnull {
				t.Fatalf("0089 defaults rows=%d want=%d empty=%t nonnull=%t",
					rows, want, empty, nonnull)
			}
		})
}

func testMigration0090AzureWorkloadIdentityDefaults(t *testing.T) {
	stable := `
		SELECT tenant_id::text, id::text, name, provider, role_arn, service_account,
		       audience, subject, target_id, array_to_string(allowed_remote_key_prefixes, ','),
		       workload_proof_ref, trust_source_id::text, enabled::text, status,
		       status_reason, created_at::text, updated_at::text
		  FROM secret_sync_workload_identity_sources
		 ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 90, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for index, tenantID := range []string{tenantA, tenantB} {
				trustID := uuid(tenantID, 9000+index)
				sourceID := uuid(tenantID, 9010+index)
				if _, err := pool.Exec(ctx, `
					INSERT INTO tenants (tenant_id, name)
					VALUES ($1, $2)
					ON CONFLICT (tenant_id) DO NOTHING`, tenantID, fmt.Sprintf("pre-0090-tenant-%d", index)); err != nil {
					t.Fatalf("seed pre-0090 tenant %s: %v", tenantID, err)
				}
				if _, err := pool.Exec(ctx, `
					INSERT INTO workload_attester_trust_sources
					       (id, tenant_id, name, method, issuer, audience, jwks,
					        enabled, created_at, updated_at)
					VALUES ($1, $2, $3, 'k8s_sat', 'https://issuer.example.test',
					        'trstctl', '{"keys":[]}'::jsonb, true,
					        '2026-07-28T11:00:00Z'::timestamptz,
					        '2026-07-28T11:00:01Z'::timestamptz)`,
					trustID, tenantID, fmt.Sprintf("pre-0090-trust-%d", index)); err != nil {
					t.Fatalf("seed pre-0090 trust source %s: %v", tenantID, err)
				}
				provider := "aws"
				roleARN := fmt.Sprintf("arn:aws:iam::12345678901%d:role/sync", index)
				serviceAccount := ""
				if index == 1 {
					provider = "gcp"
					roleARN = ""
					serviceAccount = "sync@example.iam.gserviceaccount.com"
				}
				if _, err := pool.Exec(ctx, `
					INSERT INTO secret_sync_workload_identity_sources
					       (tenant_id, id, name, provider, role_arn, service_account,
					        audience, subject, target_id, allowed_remote_key_prefixes,
					        workload_proof_ref, trust_source_id, enabled, status,
					        status_reason, created_at, updated_at)
					VALUES ($1, $2, $3, $4, $5, $6, 'trstctl', $7, $8, ARRAY['prod/'],
					        $9, $10, true, 'ready', 'configured',
					        '2026-07-28T11:01:00Z'::timestamptz,
					        '2026-07-28T11:01:01Z'::timestamptz)`,
					tenantID, sourceID, fmt.Sprintf("pre-0090-source-%d", index),
					provider, roleARN, serviceAccount,
					fmt.Sprintf("system:serviceaccount:sync:worker-%d", index),
					fmt.Sprintf("%s-target-%d", provider, index),
					fmt.Sprintf("secret://sync/proof-%d", index), trustID); err != nil {
					t.Fatalf("seed pre-0090 workload identity source %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var empty, nonnull bool
			if err := pool.QueryRow(ctx, `
				SELECT count(*),
				       bool_and(azure_tenant_id = '' AND client_id = '' AND target_scope = ''),
				       bool_and(azure_tenant_id IS NOT NULL AND client_id IS NOT NULL AND target_scope IS NOT NULL)
				  FROM secret_sync_workload_identity_sources`).Scan(&rows, &empty, &nonnull); err != nil {
				t.Fatalf("inspect 0090 Azure field defaults: %v", err)
			}
			if rows != want || !empty || !nonnull {
				t.Fatalf("0090 defaults rows=%d want=%d empty=%t nonnull=%t",
					rows, want, empty, nonnull)
			}
		})
}

func testMigration0092IdempotencyResultCodecClassification(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 92)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	type historicalRow struct {
		tenantID        string
		key             string
		binding         string
		result          []byte
		operationTenant string
		operationKey    string
		operationBind   string
		wantCodec       string
	}
	v1 := func(payload string) []byte {
		return append([]byte{'C', 'S', 'L', '1', 1}, []byte(payload)...)
	}
	rows := []historicalRow{
		{tenantA, "exact-a", "sha256:exact-a", v1("a"), tenantA, "exact-a", "sha256:exact-a", "sealed-dynamic-lease-v1"},
		{tenantB, "exact-b", "sha256:exact-b", v1("b"), tenantB, "exact-b", "sha256:exact-b", "sealed-dynamic-lease-v1"},
		{tenantA, "wrong-tenant", "sha256:wrong-tenant", v1("tenant"), tenantB, "wrong-tenant", "sha256:wrong-tenant", "raw-v0"},
		{tenantA, "wrong-key", "sha256:wrong-key", v1("key"), tenantA, "different-operation-key", "sha256:wrong-key", "raw-v0"},
		{tenantB, "wrong-binding", "sha256:idempotency-binding", v1("binding"), tenantB, "wrong-binding", "sha256:operation-binding", "raw-v0"},
		{tenantB, "wrong-header", "sha256:wrong-header", append([]byte{'C', 'S', 'L', '1', 2}, []byte("future")...), tenantB, "wrong-header", "sha256:wrong-header", "raw-v0"},
	}
	for index, row := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO idempotency_keys
			       (tenant_id, key, status, result, request_binding, created_at, completed_at)
			VALUES ($1, $2, 'completed', $3, $4,
			        '2026-07-30T10:00:00Z'::timestamptz,
			        '2026-07-30T10:00:01Z'::timestamptz)`,
			row.tenantID, row.key, row.result, row.binding); err != nil {
			t.Fatalf("seed pre-0092 idempotency row %d: %v", index, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO dynamic_secret_operations
			       (tenant_id, operation_id, idempotency_key, request_binding, action,
			        lease_id, response, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 'issue', $5, '{}'::jsonb, 'completed',
			        '2026-07-30T10:00:00Z'::timestamptz,
			        '2026-07-30T10:00:01Z'::timestamptz)`,
			row.operationTenant, fmt.Sprintf("issue:codec-%d", index), row.operationKey,
			row.operationBind, fmt.Sprintf("lease-codec-%d", index)); err != nil {
			t.Fatalf("seed pre-0092 dynamic operation %d: %v", index, err)
		}
	}

	stable := `
		SELECT tenant_id::text, key, status, encode(result, 'hex'), request_binding,
		       created_at::text, completed_at::text
		  FROM idempotency_keys
		 ORDER BY tenant_id, key`
	beforeCount, beforeChecksum := checksumQuery(t, ctx, pool, stable)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	afterCount, afterChecksum := checksumQuery(t, ctx, pool, stable)
	if afterCount != beforeCount || afterChecksum != beforeChecksum {
		t.Fatalf("0092 changed historical idempotency bytes: count %d/%d checksum %s/%s",
			beforeCount, afterCount, beforeChecksum, afterChecksum)
	}

	for _, row := range rows {
		var codec string
		if err := pool.QueryRow(ctx, `
			SELECT result_codec
			  FROM idempotency_keys
			 WHERE tenant_id = $1 AND key = $2`,
			row.tenantID, row.key).Scan(&codec); err != nil {
			t.Fatalf("read classified codec for %s/%s: %v", row.tenantID, row.key, err)
		}
		if codec != row.wantCodec {
			t.Errorf("%s/%s result_codec=%q, want %q", row.tenantID, row.key, codec, row.wantCodec)
		}
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO idempotency_keys (tenant_id, key, status, result, request_binding)
		VALUES ($1, 'post-0092-default', 'completed', 'new-result'::bytea, '')`,
		tenantA); err != nil {
		t.Fatalf("insert post-0092 default row: %v", err)
	}
	var codec string
	if err := pool.QueryRow(ctx, `
		SELECT result_codec
		  FROM idempotency_keys
		 WHERE tenant_id = $1 AND key = 'post-0092-default'`,
		tenantA).Scan(&codec); err != nil {
		t.Fatalf("read post-0092 default: %v", err)
	}
	if codec != "raw-v0" {
		t.Fatalf("post-0092 default codec=%q, want raw-v0", codec)
	}
}

// TestMigration0071HistoricalLifecycleCompositePKContent is the SCHEMA-007
// historical-shape harness. Current greenfield replay reaches v70 with composite
// primary keys because the base migration has since been corrected, but installed
// databases from the old lineage reached v70 with owners/issuers/identities using
// PRIMARY KEY (id) plus UNIQUE (tenant_id, id). This test reconstructs that exact
// shape, seeds multi-tenant lifecycle rows and dependent FK rows, applies only
// 0071, then proves row content, FK validity, RLS scoping, and composite PK
// semantics.
func TestMigration0071HistoricalLifecycleCompositePKContent(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 71)

	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fresh content database: %v", err)
	}
	t.Cleanup(pool.Close)

	applyMigrationFiles(t, ctx, pool, prefix)
	forceMigration0071HistoricalLifecycleShape(t, ctx, pool)
	for _, table := range []string{"owners", "issuers", "identities"} {
		assertPrimaryKeyColumns(t, ctx, pool, table, []string{"id"})
	}

	seedMigration0071LifecycleContent(t, ctx, pool)
	before := captureMigration0071LifecycleContent(t, ctx, pool)
	for table, snap := range before {
		if snap.count == 0 {
			t.Fatalf("precondition: %s should have historical rows before migration 0071", table)
		}
	}
	assertMigration0071ForeignKeysValid(t, ctx, pool)
	assertMigration0071OnlineSafetyClassification(t, target)

	applyMigrationFiles(t, ctx, pool, []migrationFile{target})

	after := captureMigration0071LifecycleContent(t, ctx, pool)
	for table, b := range before {
		a, ok := after[table]
		if !ok {
			t.Errorf("%s vanished after migration 0071", table)
			continue
		}
		if a.count != b.count {
			t.Errorf("%s row count changed across 0071: before=%d after=%d", table, b.count, a.count)
		}
		if a.checksum != b.checksum {
			t.Errorf("%s content changed across 0071: before=%s after=%s", table, b.checksum, a.checksum)
		}
	}
	for _, table := range []string{"owners", "issuers", "identities"} {
		assertPrimaryKeyColumns(t, ctx, pool, table, []string{"tenant_id", "id"})
	}
	assertMigration0071ForeignKeysValid(t, ctx, pool)
	assertMigration0071TenantScopedReads(t, ctx, pool, 1)
	assertMigration0071AllowsCrossTenantLifecycleIDs(t, ctx, pool)
}

// TestFutureValueChangingMigrationsRequireContentHarness is the SCHEMA-002 tripwire
// for future migrations. Creating a new table with defaults is just schema shape;
// backfilling from existing rows or default-filling columns on an already-existing
// table changes live values and needs a migration-content subtest like the two
// above.
// A migration can contain many statements. Do not join an ALTER TABLE
// constraint with a later CREATE TABLE default and infer a live-row backfill.
var valueChangingMigrationPattern = regexp.MustCompile(`(?is)\binsert\s+into\b[^;]+\bselect\b|\balter\s+table\b[^;]+\badd\s+column\b[^;]+\bdefault\b`)

func TestFutureValueChangingMigrationsRequireContentHarness(t *testing.T) {
	for _, m := range orderedMigrationFiles(t) {
		if m.version <= 51 {
			continue
		}
		if valueChangingMigrationContentHarnesses[m.version] {
			continue
		}
		if valueChangingMigrationPattern.MatchString(stripSQLLineComments(m.body)) {
			t.Errorf("%s looks like it writes live values; add an exact N-1 -> N case to TestMigrationDataContentBackfills or classify why it is shape-only", m.name)
		}
	}
}

func TestValueChangingMigrationContentClassifierKeepsStatementBoundary(t *testing.T) {
	for _, test := range []struct {
		name, sql string
		want      bool
	}{
		{"new table default after constraint", `ALTER TABLE tenants ADD CONSTRAINT tenant_check CHECK (tenant_id <> 'zero'); CREATE TABLE marker (created_at TIMESTAMPTZ DEFAULT now());`, false},
		{"existing column default", `ALTER TABLE tenant_state ADD COLUMN status TEXT DEFAULT 'ready';`, true},
		{"backfill from existing rows", `INSERT INTO tenant_state_archive SELECT * FROM tenant_state;`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := valueChangingMigrationPattern.MatchString(test.sql); got != test.want {
				t.Errorf("value-changing migration classification = %t, want %t", got, test.want)
			}
		})
	}
}

// migrationFile is one ordered migration on disk.
type migrationFile struct {
	name    string
	version int
	body    string
	noTx    bool
}

func orderedMigrationFiles(t *testing.T) []migrationFile {
	t.Helper()
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	var out []migrationFile
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("migrations", e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		body := string(raw)
		out = append(out, migrationFile{
			name:    e.Name(),
			version: migrationNumber(e.Name()),
			body:    body,
			noTx:    isNoTransactionMigration(body),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out
}

func splitMigrationsAtVersion(t *testing.T, version int) ([]migrationFile, migrationFile) {
	t.Helper()
	var prefix []migrationFile
	var target migrationFile
	found := false
	for _, m := range orderedMigrationFiles(t) {
		if m.version < version {
			prefix = append(prefix, m)
			continue
		}
		if m.version == version {
			target = m
			found = true
		}
	}
	if !found {
		t.Fatalf("migration %04d not found", version)
	}
	if len(prefix) == 0 {
		t.Fatalf("migration %04d has empty prefix; expected an N-1 boundary", version)
	}
	return prefix, target
}

func isNoTransactionMigration(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "--") {
			continue
		}
		c := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "--")))
		if c == "migrate: no-transaction" || c == "migrate: no-tx" {
			return true
		}
	}
	return false
}

// applyMigrationFiles applies migrations the way Migrate does: a no-transaction
// migration's statements run individually outside a transaction (so CREATE INDEX
// CONCURRENTLY is legal); a normal migration's whole body runs in one statement.
func applyMigrationFiles(t *testing.T, ctx context.Context, pool *pgxpool.Pool, files []migrationFile) {
	t.Helper()
	for _, m := range files {
		if m.noTx {
			for _, stmt := range splitStatements(m.body) {
				sql := strings.TrimSpace(stmt.sql)
				if stripSQLLineComments(sql) == "" || strings.TrimSpace(stripSQLLineComments(sql)) == "" {
					continue
				}
				if _, err := pool.Exec(ctx, sql); err != nil {
					t.Fatalf("apply no-tx migration %s stmt: %v\n%s", m.name, err, sql)
				}
			}
			continue
		}
		if _, err := pool.Exec(ctx, m.body); err != nil {
			t.Fatalf("apply migration %s: %v", m.name, err)
		}
	}
}

// seededContentSnapshot is one table's count and deterministic content checksum.
type seededContentSnapshot struct {
	count    int
	checksum string
}

func captureSeededContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) map[string]seededContentSnapshot {
	t.Helper()
	out := make(map[string]seededContentSnapshot, len(seededContentColumns))
	for table, proj := range seededContentColumns {
		var count int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		// md5 of the row-ordered concatenation of the stable columns. chr(31) (the
		// ASCII unit separator) joins columns and chr(30) joins rows, so neither can
		// collide with ordinary data. A NULL aggregate (no rows) is coalesced to a
		// constant so the checksum is always defined.
		q := fmt.Sprintf(
			`SELECT COALESCE(md5(string_agg(row_blob, chr(30) ORDER BY %s)), 'empty')
			   FROM (SELECT concat_ws(chr(31), %s) AS row_blob, %s FROM %s) s`,
			proj.orderBy, proj.cols, proj.orderBy, table)
		var sum string
		if err := pool.QueryRow(ctx, q).Scan(&sum); err != nil {
			t.Fatalf("checksum %s: %v", table, err)
		}
		out[table] = seededContentSnapshot{count: count, checksum: sum}
	}
	return out
}

func assertColumnDefault(t *testing.T, ctx context.Context, pool *pgxpool.Pool, table, column, _ string) {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.columns
		                 WHERE table_name = $1 AND column_name = $2)`,
		table, column).Scan(&exists); err != nil {
		t.Fatalf("column existence %s.%s: %v", table, column, err)
	}
	if !exists {
		t.Errorf("expected additive column %s.%s to exist after migration", table, column)
	}
}

func checksumQuery(t *testing.T, ctx context.Context, pool *pgxpool.Pool, selectSQL string) (int, string) {
	t.Helper()
	q := fmt.Sprintf(`
		SELECT count(*), COALESCE(md5(string_agg(row_blob, chr(30))), 'empty')
		  FROM (SELECT concat_ws(chr(31), q.*) AS row_blob FROM (%s) q) s`, selectSQL)
	var count int
	var checksum string
	if err := pool.QueryRow(ctx, q).Scan(&count, &checksum); err != nil {
		t.Fatalf("checksum query: %v\n%s", err, q)
	}
	return count, checksum
}

func seedSecretStoreBackfillContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	rows := []struct {
		tenantID string
		name     string
		sealed   []byte
		version  int
		updated  string
	}{
		{tenantID: tenantA, name: "api-key", sealed: []byte("sealed-secret-a"), version: 3, updated: "2026-01-02T03:04:05Z"},
		{tenantID: tenantA, name: "webhook-token", sealed: []byte("sealed-hook-a"), version: 8, updated: "2026-01-03T03:04:05Z"},
		{tenantID: tenantB, name: "api-key", sealed: []byte("sealed-secret-b"), version: 5, updated: "2026-01-04T03:04:05Z"},
	}
	for _, r := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO secret_store (tenant_id, name, sealed, version, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5::timestamptz, $5::timestamptz)`,
			r.tenantID, r.name, r.sealed, r.version, r.updated); err != nil {
			t.Fatalf("seed secret_store %s/%s: %v", r.tenantID, r.name, err)
		}
	}
}

func seedDiscoveryFindingBackfillContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	rows := []struct {
		tenantID    string
		sourceID    string
		runID       string
		findingID   string
		kind        string
		ref         string
		provenance  string
		fingerprint string
		riskScore   int
		metadata    string
	}{
		{
			tenantID:    tenantA,
			sourceID:    uuid(tenantA, 51),
			runID:       uuid(tenantA, 52),
			findingID:   uuid(tenantA, 53),
			kind:        "x509",
			ref:         "spiffe://tenant-a/workload-a",
			provenance:  "scan:a",
			fingerprint: "sha256:a",
			riskScore:   17,
			metadata:    `{"issuer":"ca-a","path":"/etc/a.pem"}`,
		},
		{
			tenantID:    tenantB,
			sourceID:    uuid(tenantB, 51),
			runID:       uuid(tenantB, 52),
			findingID:   uuid(tenantB, 53),
			kind:        "ssh",
			ref:         "host-b",
			provenance:  "scan:b",
			fingerprint: "sha256:b",
			riskScore:   29,
			metadata:    `{"host":"b.example.test","port":22}`,
		},
	}
	for _, r := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO discovery_sources (id, tenant_id, kind, name, config, created_at, updated_at)
			VALUES ($1, $2, 'network', $3, '{"cidr":"10.0.0.0/24"}'::jsonb, '2026-01-05T03:04:05Z'::timestamptz, '2026-01-05T03:04:05Z'::timestamptz)`,
			r.sourceID, r.tenantID, "source-"+r.tenantID); err != nil {
			t.Fatalf("seed discovery source %s: %v", r.tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO discovery_runs (id, tenant_id, source_id, status, dry_run, requested_by, targets, discovered, failed, rejected, error, started_at, completed_at, created_at)
			VALUES ($1, $2, $3, 'completed', false, 'schema-test', 2, 1, 0, 0, '', '2026-01-05T03:04:06Z'::timestamptz, '2026-01-05T03:04:07Z'::timestamptz, '2026-01-05T03:04:05Z'::timestamptz)`,
			r.runID, r.tenantID, r.sourceID); err != nil {
			t.Fatalf("seed discovery run %s: %v", r.tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO discovery_findings (id, tenant_id, run_id, source_id, kind, ref, provenance, fingerprint, risk_score, metadata, discovered_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, '2026-01-05T03:04:08Z'::timestamptz)`,
			r.findingID, r.tenantID, r.runID, r.sourceID, r.kind, r.ref, r.provenance, r.fingerprint, r.riskScore, r.metadata); err != nil {
			t.Fatalf("seed discovery finding %s: %v", r.tenantID, err)
		}
	}
}

func discoveryFindingStableProjectionSQL() string {
	return `
		SELECT id::text,
		       tenant_id::text,
		       run_id::text,
		       source_id::text,
		       kind,
		       ref,
		       provenance,
		       fingerprint,
		       risk_score::text,
		       metadata::text,
		       discovered_at::text
		  FROM discovery_findings
		 ORDER BY tenant_id, id`
}

func TestMigration0530PreservesRoutingPoliciesAndScopesTheirIdentity(t *testing.T) {
	runPopulatedDefaultMigrationHarness(t, 530, notificationRoutingPolicyStableProjectionSQL(),
		func(ctx context.Context, pool *pgxpool.Pool) {
			seedNotificationRoutingPolicyMetadataContent(t, ctx, pool)
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			sharedID := uuid(tenantA, 62)
			if _, err := pool.Exec(ctx, `
				INSERT INTO notification_routing_policies
				(id, tenant_id, name, channels_by_severity, default_channels, created_at, updated_at)
				VALUES ($1, $2, 'tenant-local route', '{}'::jsonb, '[]'::jsonb, now(), now())`,
				sharedID, tenantB); err != nil {
				t.Fatalf("insert independent tenant routing policy identity: %v", err)
			}
			var count int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_routing_policies
				WHERE id = $1 AND tenant_id IN ($2, $3)`,
				sharedID, tenantA, tenantB).Scan(&count); err != nil || count != 2 {
				t.Fatalf("tenant-scoped routing identity rows=%d err=%v, want 2", count, err)
			}
			var original string
			if err := pool.QueryRow(ctx, `SELECT name FROM notification_routing_policies
				WHERE tenant_id = $1 AND id = $2`, tenantA, sharedID).Scan(&original); err != nil || original != "critical-escalation" {
				t.Fatalf("existing routing policy after tenant-local insert: name=%q err=%v", original, err)
			}
		})
}

func seedNotificationRoutingPolicyMetadataContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	rows := []struct {
		tenantID           string
		id                 string
		name               string
		channelsBySeverity string
		defaultChannels    string
		createdAt          string
		updatedAt          string
	}{
		{
			tenantID:           tenantA,
			id:                 uuid(tenantA, 62),
			name:               "critical-escalation",
			channelsBySeverity: `{"critical":["slack","webhook"],"warning":["email"]}`,
			defaultChannels:    `["email"]`,
			createdAt:          "2026-01-06T03:04:05Z",
			updatedAt:          "2026-01-06T03:04:06Z",
		},
		{
			tenantID:           tenantB,
			id:                 uuid(tenantB, 62),
			name:               "low-signal-digest",
			channelsBySeverity: `{"low":["email"]}`,
			defaultChannels:    `["webhook"]`,
			createdAt:          "2026-01-07T03:04:05Z",
			updatedAt:          "2026-01-07T03:04:06Z",
		},
	}
	for _, r := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO notification_routing_policies (
			    id, tenant_id, name, channels_by_severity, default_channels, created_at, updated_at
			)
			VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::timestamptz, $7::timestamptz)`,
			r.id, r.tenantID, r.name, r.channelsBySeverity, r.defaultChannels, r.createdAt, r.updatedAt); err != nil {
			t.Fatalf("seed notification routing policy %s/%s: %v", r.tenantID, r.name, err)
		}
	}
}

func notificationRoutingPolicyStableProjectionSQL() string {
	return `
		SELECT id::text,
		       tenant_id::text,
		       name,
		       channels_by_severity::text,
		       default_channels::text,
		       created_at::text,
		       updated_at::text
		  FROM notification_routing_policies
		 ORDER BY tenant_id, id`
}

func forceMigration0071HistoricalLifecycleShape(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	stmts := []string{
		`ALTER TABLE identities DROP CONSTRAINT IF EXISTS identities_tenant_id_owner_id_fkey`,
		`ALTER TABLE identities DROP CONSTRAINT IF EXISTS identities_tenant_id_issuer_id_fkey`,
		`ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_tenant_id_owner_id_fkey`,
		`ALTER TABLE attestations DROP CONSTRAINT IF EXISTS attestations_tenant_id_identity_id_fkey`,

		`ALTER TABLE owners DROP CONSTRAINT IF EXISTS owners_tenant_id_id_key`,
		`ALTER TABLE owners DROP CONSTRAINT IF EXISTS owners_pkey`,
		`ALTER TABLE owners ADD CONSTRAINT owners_pkey PRIMARY KEY (id)`,
		`ALTER TABLE owners ADD CONSTRAINT owners_tenant_id_id_key UNIQUE (tenant_id, id)`,

		`ALTER TABLE issuers DROP CONSTRAINT IF EXISTS issuers_tenant_id_id_key`,
		`ALTER TABLE issuers DROP CONSTRAINT IF EXISTS issuers_pkey`,
		`ALTER TABLE issuers ADD CONSTRAINT issuers_pkey PRIMARY KEY (id)`,
		`ALTER TABLE issuers ADD CONSTRAINT issuers_tenant_id_id_key UNIQUE (tenant_id, id)`,

		`ALTER TABLE identities DROP CONSTRAINT IF EXISTS identities_tenant_id_id_key`,
		`ALTER TABLE identities DROP CONSTRAINT IF EXISTS identities_pkey`,
		`ALTER TABLE identities ADD CONSTRAINT identities_pkey PRIMARY KEY (id)`,
		`ALTER TABLE identities ADD CONSTRAINT identities_tenant_id_id_key UNIQUE (tenant_id, id)`,

		`ALTER TABLE identities ADD CONSTRAINT identities_tenant_id_owner_id_fkey FOREIGN KEY (tenant_id, owner_id) REFERENCES owners (tenant_id, id)`,
		`ALTER TABLE identities ADD CONSTRAINT identities_tenant_id_issuer_id_fkey FOREIGN KEY (tenant_id, issuer_id) REFERENCES issuers (tenant_id, id)`,
		`ALTER TABLE certificates ADD CONSTRAINT certificates_tenant_id_owner_id_fkey FOREIGN KEY (tenant_id, owner_id) REFERENCES owners (tenant_id, id)`,
		`ALTER TABLE attestations ADD CONSTRAINT attestations_tenant_id_identity_id_fkey FOREIGN KEY (tenant_id, identity_id) REFERENCES identities (tenant_id, id)`,
	}
	for _, stmt := range stmts {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("force historical 0071 shape: %v\n%s", err, stmt)
		}
	}
}

func seedMigration0071LifecycleContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	rows := []struct {
		tenantID   string
		ownerID    string
		issuerID   string
		identityID string
		certID     string
		attestID   string
		label      string
	}{
		{
			tenantID:   tenantA,
			ownerID:    uuid(tenantA, 7101),
			issuerID:   uuid(tenantA, 7102),
			identityID: uuid(tenantA, 7103),
			certID:     uuid(tenantA, 7104),
			attestID:   uuid(tenantA, 7105),
			label:      "alpha",
		},
		{
			tenantID:   tenantB,
			ownerID:    uuid(tenantB, 7201),
			issuerID:   uuid(tenantB, 7202),
			identityID: uuid(tenantB, 7203),
			certID:     uuid(tenantB, 7204),
			attestID:   uuid(tenantB, 7205),
			label:      "bravo",
		},
	}
	for _, r := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO owners (id, tenant_id, kind, name, email, created_at)
			VALUES ($1, $2, 'Service', $3, $4, '2026-02-01T00:00:00Z'::timestamptz)`,
			r.ownerID, r.tenantID, "owner-"+r.label, r.label+"@example.test"); err != nil {
			t.Fatalf("seed 0071 owner %s: %v", r.tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO issuers (id, tenant_id, kind, name, chain, public_key, internal, created_at)
			VALUES ($1, $2, 'x509', $3, ARRAY[$4]::text[], $5, true, '2026-02-01T00:01:00Z'::timestamptz)`,
			r.issuerID, r.tenantID, "issuer-"+r.label, "chain-"+r.label, "pub-"+r.label); err != nil {
			t.Fatalf("seed 0071 issuer %s: %v", r.tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO identities (
			    id, tenant_id, kind, name, owner_id, issuer_id, status,
			    not_before, not_after, attributes, created_at
			)
			VALUES (
			    $1, $2, 'x509', $3, $4, $5, 'issued',
			    '2026-02-01T00:02:00Z'::timestamptz,
			    '2026-05-01T00:02:00Z'::timestamptz,
			    $6::jsonb,
			    '2026-02-01T00:02:30Z'::timestamptz
			)`,
			r.identityID, r.tenantID, "identity-"+r.label, r.ownerID, r.issuerID, `{"env":"`+r.label+`"}`); err != nil {
			t.Fatalf("seed 0071 identity %s: %v", r.tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO certificates (
			    id, tenant_id, owner_id, subject, sans, issuer, serial, fingerprint,
			    key_algorithm, not_before, not_after, deployment_location, source, created_at
			)
			VALUES (
			    $1, $2, $3, $4, ARRAY[$5]::text[], $6, $7, $8,
			    'ecdsa-p256',
			    '2026-02-01T00:03:00Z'::timestamptz,
			    '2026-05-01T00:03:00Z'::timestamptz,
			    $9, 'schema-007',
			    '2026-02-01T00:03:30Z'::timestamptz
			)`,
			r.certID, r.tenantID, r.ownerID, "CN="+r.label+".example.test", r.label+".example.test",
			"issuer-"+r.label, "serial-"+r.label, "fp-"+r.label, "/etc/trstctl/"+r.label); err != nil {
			t.Fatalf("seed 0071 certificate %s: %v", r.tenantID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO attestations (id, tenant_id, identity_id, kind, evidence, verified_at, created_at)
			VALUES (
			    $1, $2, $3, 'manual',
			    $4::jsonb,
			    '2026-02-01T00:04:00Z'::timestamptz,
			    '2026-02-01T00:04:30Z'::timestamptz
			)`,
			r.attestID, r.tenantID, r.identityID, `{"ticket":"`+r.label+`"}`); err != nil {
			t.Fatalf("seed 0071 attestation %s: %v", r.tenantID, err)
		}
	}
}

var migration0071LifecycleContentColumns = map[string]struct {
	cols    string
	orderBy string
}{
	"owners": {
		cols:    "id::text, tenant_id::text, kind, name, email, created_at::text",
		orderBy: "tenant_id, id",
	},
	"issuers": {
		cols:    "id::text, tenant_id::text, kind, name, array_to_string(chain, ','), public_key, internal::text, created_at::text",
		orderBy: "tenant_id, id",
	},
	"identities": {
		cols:    "id::text, tenant_id::text, kind, name, owner_id::text, issuer_id::text, status, not_before::text, not_after::text, attributes::text, created_at::text",
		orderBy: "tenant_id, id",
	},
	"certificates": {
		cols:    "id::text, tenant_id::text, owner_id::text, subject, array_to_string(sans, ','), issuer, serial, fingerprint, key_algorithm, not_before::text, not_after::text, deployment_location, source, created_at::text",
		orderBy: "tenant_id, id",
	},
	"attestations": {
		cols:    "id::text, tenant_id::text, identity_id::text, kind, evidence::text, verified_at::text, created_at::text",
		orderBy: "tenant_id, id",
	},
}

func captureMigration0071LifecycleContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) map[string]seededContentSnapshot {
	t.Helper()
	out := make(map[string]seededContentSnapshot, len(migration0071LifecycleContentColumns))
	for table, proj := range migration0071LifecycleContentColumns {
		q := fmt.Sprintf(
			`SELECT count(*), COALESCE(md5(string_agg(row_blob, chr(30) ORDER BY %s)), 'empty')
			   FROM (SELECT concat_ws(chr(31), %s) AS row_blob, %s FROM %s) s`,
			proj.orderBy, proj.cols, proj.orderBy, table)
		var count int
		var sum string
		if err := pool.QueryRow(ctx, q).Scan(&count, &sum); err != nil {
			t.Fatalf("capture 0071 content for %s: %v", table, err)
		}
		out[table] = seededContentSnapshot{count: count, checksum: sum}
	}
	return out
}

func assertPrimaryKeyColumns(t *testing.T, ctx context.Context, pool *pgxpool.Pool, table string, want []string) {
	t.Helper()
	rows, err := pool.Query(ctx, `
		SELECT a.attname
		  FROM pg_constraint c
		  JOIN unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
		  JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
		 WHERE c.conrelid = $1::regclass
		   AND c.contype = 'p'
		 ORDER BY k.ord`, table)
	if err != nil {
		t.Fatalf("query primary key for %s: %v", table, err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var col string
		if err := rows.Scan(&col); err != nil {
			t.Fatalf("scan primary key for %s: %v", table, err)
		}
		got = append(got, col)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate primary key for %s: %v", table, err)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s primary key columns = %v, want %v", table, got, want)
	}
}

func assertMigration0071ForeignKeysValid(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	checks := []struct {
		table  string
		name   string
		target string
	}{
		{table: "identities", name: "identities_tenant_id_owner_id_fkey", target: "owners"},
		{table: "identities", name: "identities_tenant_id_issuer_id_fkey", target: "issuers"},
		{table: "certificates", name: "certificates_tenant_id_owner_id_fkey", target: "owners"},
		{table: "attestations", name: "attestations_tenant_id_identity_id_fkey", target: "identities"},
	}
	for _, c := range checks {
		var valid bool
		if err := pool.QueryRow(ctx, `
			SELECT convalidated
			  FROM pg_constraint
			 WHERE conrelid = $1::regclass
			   AND conname = $2
			   AND contype = 'f'
			   AND confrelid = $3::regclass`,
			c.table, c.name, c.target).Scan(&valid); err != nil {
			t.Fatalf("query FK %s.%s -> %s: %v", c.table, c.name, c.target, err)
		}
		if !valid {
			t.Fatalf("FK %s.%s -> %s is not validated", c.table, c.name, c.target)
		}
	}
}

func assertMigration0071OnlineSafetyClassification(t *testing.T, target migrationFile) {
	t.Helper()
	if target.version != 71 {
		t.Fatalf("target migration version = %d, want 71", target.version)
	}
	dropPrimaryKeyConstraintRe := regexp.MustCompile(`(?i)\bdrop\s+constraint\s+(?:if\s+exists\s+)?"?[a-z0-9_]*pkey"?\b`)
	addPrimaryKeyConstraintRe := regexp.MustCompile(`(?i)\badd\s+(?:constraint\s+"?[a-z0-9_]+"?\s+)?primary\s+key\b`)
	want := map[string]bool{
		"owners/drop-pkey":     false,
		"owners/add-pkey":      false,
		"issuers/drop-pkey":    false,
		"issuers/add-pkey":     false,
		"identities/drop-pkey": false,
		"identities/add-pkey":  false,
	}
	for _, stmt := range splitStatements(target.body) {
		body := stripSQLLineComments(stmt.sql)
		dropsPK := dropPrimaryKeyConstraintRe.MatchString(body)
		addsPK := addPrimaryKeyConstraintRe.MatchString(body)
		if !dropsPK && !addsPK {
			continue
		}
		table, ok := alterTargetTable(body)
		if !ok {
			t.Fatalf("0071 lock-heavy primary-key statement has no ALTER TABLE target: %s", oneLine(body))
		}
		op := "drop-pkey"
		if addsPK {
			op = "add-pkey"
		}
		key := table + "/" + op
		if _, ok := want[key]; !ok {
			t.Fatalf("0071 has unexpected primary-key rewrite classification %s in %s", key, oneLine(body))
		}
		if !stmt.onlineSafe {
			t.Fatalf("0071 %s lacks an online-safe justification comment: %s", key, oneLine(stmt.sql))
		}
		want[key] = true
	}
	for key, seen := range want {
		if !seen {
			t.Fatalf("0071 missing online-safety classification for %s", key)
		}
	}
}

func assertMigration0071TenantScopedReads(t *testing.T, ctx context.Context, pool *pgxpool.Pool, wantPerTenant int) {
	t.Helper()
	for _, tenantID := range []string{tenantA, tenantB} {
		for _, table := range []string{"owners", "issuers", "identities", "certificates", "attestations"} {
			got := countRowsAsTenant(t, ctx, pool, tenantID, table)
			if got != wantPerTenant {
				t.Fatalf("%s visible %s rows = %d, want %d", tenantID, table, got, wantPerTenant)
			}
		}
	}
}

func countRowsAsTenant(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID, table string) int {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tenant-scoped count: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE trstctl_app"); err != nil {
		t.Fatalf("set tenant role: %v", err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('trstctl.tenant_id', $1, true)", tenantID); err != nil {
		t.Fatalf("set tenant id: %v", err)
	}
	var count int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil {
		t.Fatalf("tenant-scoped count %s/%s: %v", tenantID, table, err)
	}
	return count
}

func assertMigration0071AllowsCrossTenantLifecycleIDs(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	ownerID := uuid(tenantA, 7101)
	issuerID := uuid(tenantA, 7102)
	identityID := uuid(tenantA, 7103)
	if _, err := pool.Exec(ctx, `
		INSERT INTO owners (id, tenant_id, kind, name, email, created_at)
		VALUES ($1, $2, 'Service', 'tenant-b-duplicate-owner', 'dup@example.test', '2026-02-02T00:00:00Z'::timestamptz)`,
		ownerID, tenantB); err != nil {
		t.Fatalf("insert cross-tenant duplicate owner id after 0071: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO issuers (id, tenant_id, kind, name, chain, public_key, internal, created_at)
		VALUES ($1, $2, 'x509', 'tenant-b-duplicate-issuer', ARRAY['dup-chain']::text[], 'dup-pub', true, '2026-02-02T00:01:00Z'::timestamptz)`,
		issuerID, tenantB); err != nil {
		t.Fatalf("insert cross-tenant duplicate issuer id after 0071: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO identities (
		    id, tenant_id, kind, name, owner_id, issuer_id, status,
		    not_before, not_after, attributes, created_at
		)
		VALUES (
		    $1, $2, 'x509', 'tenant-b-duplicate-identity', $3, $4, 'issued',
		    '2026-02-02T00:02:00Z'::timestamptz,
		    '2026-05-02T00:02:00Z'::timestamptz,
		    '{"env":"duplicate"}'::jsonb,
		    '2026-02-02T00:02:30Z'::timestamptz
		)`,
		identityID, tenantB, ownerID, issuerID); err != nil {
		t.Fatalf("insert cross-tenant duplicate identity id after 0071: %v", err)
	}
	if got := countRowsAsTenant(t, ctx, pool, tenantA, "owners"); got != 1 {
		t.Fatalf("tenant A owner visibility after cross-tenant duplicate = %d, want 1", got)
	}
	if got := countRowsAsTenant(t, ctx, pool, tenantB, "owners"); got != 2 {
		t.Fatalf("tenant B owner visibility after cross-tenant duplicate = %d, want 2", got)
	}
}

// seedMigrationContent inserts representative rows for tenantID across the read
// model, independent state, sealed-secret blobs, the outbox, and the idempotency
// ledger. It uses the superuser pool (bypasses RLS) so it can write explicit
// tenant_id values for multiple tenants directly; FORCE RLS is exercised elsewhere.
func seedMigrationContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID string) {
	t.Helper()
	ownerID := uuid(tenantID, 21)
	stmts := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO owners (id, tenant_id, kind, name, email) VALUES ($1,$2,'Service','svc-owner',$3)`,
			[]any{ownerID, tenantID, "owner-" + tenantID + "@example.test"}},
		{`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, fingerprint)
		  VALUES ($1,$2,$3,'CN=seed', ARRAY['a.seed.test','b.seed.test']::text[], $4)`,
			[]any{uuid(tenantID, 22), tenantID, ownerID, "fp-" + tenantID}},
		{`INSERT INTO ssh_keys (id, tenant_id, fingerprint, comment, location)
		  VALUES ($1,$2,$3,'ops@host','/etc/ssh')`,
			[]any{uuid(tenantID, 23), tenantID, "ssh-" + tenantID}},
		{`INSERT INTO secret_store (tenant_id, name, sealed) VALUES ($1,'api-key',$2)`,
			[]any{tenantID, []byte("sealed-secret-" + tenantID)}},
		{`INSERT INTO credentials (id, tenant_id, scope, ref, name, sealed)
		  VALUES ($1,$2,'issuer','ref-1','api_key',$3)`,
			[]any{uuid(tenantID, 24), tenantID, []byte("sealed-cred-" + tenantID)}},
		{`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status)
		  VALUES ($1,'webhook',$2,$3,'pending')`,
			[]any{tenantID, []byte("payload-" + tenantID), "idem-out-" + tenantID}},
		{`INSERT INTO idempotency_keys (tenant_id, key, status, result)
		  VALUES ($1,$2,'completed',$3)`,
			[]any{tenantID, "idem-" + tenantID, []byte("result-" + tenantID)}},
	}
	for _, s := range stmts {
		if _, err := pool.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("seed content for %s: %v\n%s", tenantID, err, s.sql)
		}
	}
}

// seedOutboxClaimContent puts a realistic in-flight queue in front of migration
// 0098: entries in different states, for different tenants, with the retry
// metadata a real backlog carries. The migration must leave every byte of it
// alone.
func seedOutboxClaimContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	rows := []struct {
		tenantID    string
		destination string
		payload     []byte
		idemKey     string
		status      string
		attempts    int
		lastError   string
		delivered   bool
	}{
		{tenantID: tenantA, destination: "ca.issue", payload: []byte(`{"identity_id":"a1"}`), idemKey: "issue:a1", status: "pending"},
		{tenantID: tenantA, destination: "connector.deploy", payload: []byte(`{"target":"edge"}`), idemKey: "deploy:a1", status: "pending", attempts: 2, lastError: "connector timeout"},
		{tenantID: tenantA, destination: "notification.expiry", payload: []byte(`{"cert":"a2"}`), idemKey: "expiry:a2", status: "delivered", attempts: 1, delivered: true},
		{tenantID: tenantB, destination: "ca.issue", payload: []byte(`{"identity_id":"b1"}`), idemKey: "issue:b1", status: "pending"},
	}
	for _, r := range rows {
		delivered := "NULL"
		if r.delivered {
			delivered = "'2026-02-01T00:00:00Z'::timestamptz"
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, attempts, last_error, delivered_at)
			VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), `+delivered+`)`,
			r.tenantID, r.destination, r.payload, r.idemKey, r.status, r.attempts, r.lastError); err != nil {
			t.Fatalf("seed outbox %s/%s: %v", r.tenantID, r.idemKey, err)
		}
	}
}

// seedBootstrapTokenContent populates agent_bootstrap_tokens across two tenants
// with a live token, an already-redeemed one, and an identity-pinned one, so the
// 0100 content case has real single-use state to protect.
func seedBootstrapTokenContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	rows := []struct {
		tenantID string
		hash     string
		identity string
		used     bool
	}{
		{tenantID: tenantA, hash: "hash-a-live", identity: ""},
		{tenantID: tenantA, hash: "hash-a-used", identity: "", used: true},
		{tenantID: tenantA, hash: "hash-a-pinned", identity: "node-a-1"},
		{tenantID: tenantB, hash: "hash-b-live", identity: "edge-b-1"},
	}
	for _, r := range rows {
		used := "NULL"
		if r.used {
			used = "'2026-02-01T00:00:00Z'::timestamptz"
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO agent_bootstrap_tokens (id, tenant_id, token_hash, allowed_identity, expires_at, used_at)
			VALUES (gen_random_uuid(), $1, $2, $3, '2026-12-01T00:00:00Z'::timestamptz, `+used+`)`,
			r.tenantID, r.hash, r.identity); err != nil {
			t.Fatalf("seed bootstrap token %s/%s: %v", r.tenantID, r.hash, err)
		}
	}
}

// seedAgentRoleContent populates the agents read model across two tenants so the
// 0101 content case has a real fleet to protect.
func seedAgentRoleContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	rows := []struct {
		tenantID string
		name     string
		status   string
		version  string
	}{
		{tenantID: tenantA, name: "node-a-1", status: "active", version: "1.4.0"},
		{tenantID: tenantA, name: "node-a-2", status: "stale", version: "1.3.9"},
		{tenantID: tenantB, name: "edge-b-1", status: "active", version: "1.4.0"},
	}
	for _, r := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO agents (id, tenant_id, name, status, version, last_seen_at)
			VALUES (gen_random_uuid(), $1, $2, $3, $4, '2026-02-01T00:00:00Z'::timestamptz)`,
			r.tenantID, r.name, r.status, r.version); err != nil {
			t.Fatalf("seed agent %s/%s: %v", r.tenantID, r.name, err)
		}
	}
}

// seedADCSPostureContent populates the AD CS posture read model across two
// tenants so the 0105 content case has real rows to protect.
func seedADCSPostureContent(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	rows := []struct {
		tenantID string
		domain   string
		template string
		severity string
		count    int
	}{
		{tenantA, "CORP-CA", "WebServer", "", 0},
		{tenantA, "CORP-CA", "UserAuth", "critical", 2},
		{tenantB, "OTHER-CA", "WebServer", "high", 1},
	}
	for _, r := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO adcs_template_posture
			    (tenant_id, domain, template, worst_severity, finding_count, findings)
			VALUES ($1, $2, $3, $4, $5, '[]'::jsonb)`,
			r.tenantID, r.domain, r.template, r.severity, r.count); err != nil {
			t.Fatalf("seed adcs posture %s/%s: %v", r.domain, r.template, err)
		}
	}
}

// A70: the soak column arrives with a zero default, so every campaign opened
// before it keeps advancing a verified ring at once; nothing is reinterpreted.
func TestMigration0297GivesExistingCampaignsNoSoak(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 297)
	if target.noTx || target.name != "0297_agent_upgrade_soak.sql" {
		t.Fatalf("migration 0297 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	campaignID := uuid(tenantA, 29701)
	if _, err := pool.Exec(ctx, `
		INSERT INTO agent_upgrade_campaigns (id, tenant_id, target_version, status)
		VALUES ($1, $2, '2.0.0', 'running')`, campaignID, tenantA); err != nil {
		t.Fatalf("seed pre-0297 campaign: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var soak int
	if err := pool.QueryRow(ctx, `SELECT soak_seconds FROM agent_upgrade_campaigns WHERE tenant_id=$1 AND id=$2`, tenantA, campaignID).Scan(&soak); err != nil {
		t.Fatal(err)
	}
	if soak != 0 {
		t.Fatalf("legacy campaign soak_seconds = %d, want 0", soak)
	}
	if _, err := pool.Exec(ctx, `UPDATE agent_upgrade_campaigns SET soak_seconds = 600 WHERE tenant_id=$1 AND id=$2`, tenantA, campaignID); err != nil {
		t.Fatalf("0297 refused a soak window: %v", err)
	}
}

// A84: the self-authenticating flag and the owner pin arrive false and empty,
// so every github_oidc trust source created before it still needs an API
// token beside the attestation; no pipeline becomes tokenless by migration.
func TestMigration0298LeavesExistingTrustSourcesTokenBound(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 298)
	if target.noTx || target.name != "0298_self_authenticating_attester_trust.sql" {
		t.Fatalf("migration 0298 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	sourceID := uuid(tenantA, 29801)
	if _, err := pool.Exec(ctx, `
		INSERT INTO workload_attester_trust_sources (id, tenant_id, name, method, issuer, audience, jwks, created_at, updated_at)
		VALUES ($1, $2, 'ci', 'github_oidc', 'https://token.actions.githubusercontent.com', 'trstctl', '{"keys":[]}'::jsonb, now(), now())`,
		sourceID, tenantA); err != nil {
		t.Fatalf("seed pre-0298 trust source: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var selfAuthenticating bool
	var owners []string
	if err := pool.QueryRow(ctx, `SELECT self_authenticating, allowed_owners FROM workload_attester_trust_sources WHERE tenant_id=$1 AND id=$2`, tenantA, sourceID).Scan(&selfAuthenticating, &owners); err != nil {
		t.Fatal(err)
	}
	if selfAuthenticating || len(owners) != 0 {
		t.Fatalf("legacy trust source self_authenticating=%t allowed_owners=%v, want false and empty", selfAuthenticating, owners)
	}
	if _, err := pool.Exec(ctx, `UPDATE workload_attester_trust_sources SET self_authenticating = true, allowed_owners = ARRAY['acme'] WHERE tenant_id=$1 AND id=$2`, tenantA, sourceID); err != nil {
		t.Fatalf("0298 refused the flag and pin: %v", err)
	}
}

// A91: the agent lifecycle receipts start from the agents a tenant already had,
// so a tenant that predates the receipts reconciles its agents gauge from the
// same baseline the gauge counts; a later receipt never moves an earlier
// first-seen time, and an offboarded agent keeps its offboarding instant.
func TestMigration0300CapturesExistingAgentsAsLifecycleReceipts(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 300)
	if target.noTx || target.name != "0300_agent_lifecycle_receipts.sql" {
		t.Fatalf("migration 0300 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	live, gone := uuid(tenantA, 30001), uuid(tenantA, 30002)
	created := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	offboarded := created.Add(48 * time.Hour)
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, tenant_id, name, status, version, created_at) VALUES ($1, $2, 'live', 'active', '1.0', $3)`,
		live, tenantA, created); err != nil {
		t.Fatalf("seed pre-0300 live agent: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, tenant_id, name, status, version, created_at, offboarded_at) VALUES ($1, $2, 'gone', 'offboarded', '1.0', $3, $4)`,
		gone, tenantA, created, offboarded); err != nil {
		t.Fatalf("seed pre-0300 offboarded agent: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var liveSeen time.Time
	var liveGone *time.Time
	if err := pool.QueryRow(ctx, `SELECT first_seen_at, offboarded_at FROM agent_lifecycle_receipts WHERE tenant_id=$1 AND agent_id=$2`, tenantA, live).Scan(&liveSeen, &liveGone); err != nil {
		t.Fatalf("live agent receipt: %v", err)
	}
	if !liveSeen.Equal(created) || liveGone != nil {
		t.Fatalf("live receipt = seen %s offboarded %v, want %s and nil", liveSeen, liveGone, created)
	}
	var goneAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT offboarded_at FROM agent_lifecycle_receipts WHERE tenant_id=$1 AND agent_id=$2`, tenantA, gone).Scan(&goneAt); err != nil {
		t.Fatalf("offboarded agent receipt: %v", err)
	}
	if goneAt == nil || !goneAt.Equal(offboarded) {
		t.Fatalf("offboarded receipt = %v, want %s", goneAt, offboarded)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM agent_lifecycle_receipts WHERE tenant_id=$1`, tenantA).Scan(&n); err != nil || n != 2 {
		t.Fatalf("receipts = %d %v, want exactly the two pre-existing agents", n, err)
	}
}

// A92: the managed-offering marker arrives false on every existing tenant: a
// tenant registered any other way is not a managed customer and must not
// count against the licensed band.
func TestMigration0301LeavesExistingTenantsUnmanaged(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 301)
	if target.noTx || target.name != "0301_managed_tenants.sql" {
		t.Fatalf("migration 0301 classification = name:%q no_tx:%t", target.name, target.noTx)
	}
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, 'legacy')`, tenantA); err != nil {
		t.Fatalf("seed pre-0301 tenant: %v", err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var managed bool
	var providerTenant *string
	if err := pool.QueryRow(ctx, `SELECT managed_offering, provider_tenant_id::text FROM tenants WHERE tenant_id=$1`, tenantA).Scan(&managed, &providerTenant); err != nil {
		t.Fatalf("legacy tenant row: %v", err)
	}
	if managed || providerTenant != nil {
		t.Fatalf("legacy tenant managed=%t provider=%v, want false and nil", managed, providerTenant)
	}
	if _, err := pool.Exec(ctx, `UPDATE tenants SET managed_offering = true, provider_tenant_id = $2 WHERE tenant_id = $1`, tenantA, "b7100000-0000-4000-8000-000000000002"); err != nil {
		t.Fatalf("0301 refused the managed marker: %v", err)
	}
}

// 0562 (C0370): grants recorded before the policy columns keep today's
// behavior, so they start with no recorded consent rule.
func testMigration0562ProviderBreakglassGrantsStartWithoutRecordedPolicy(t *testing.T) {
	const stable = `SELECT id, tenant_id::text, operator_id, operator_email, reason,
		requested_at::text, expires_at::text, consented_by
		FROM provider_breakglass_grants ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 562, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO provider_breakglass_grants
					(id, tenant_id, operator_id, operator_email, reason, requested_at, expires_at, consented_by)
					VALUES ($1,$2,'op','op@example.test','legacy',
					'2026-10-01T00:00:00Z'::timestamptz,'2026-10-01T01:00:00Z'::timestamptz,$3)`,
					fmt.Sprintf("grant-0562-%d", i+1), tenantID, fmt.Sprintf("approver-%d", i+1)); err != nil {
					t.Fatalf("seed pre-0562 grant for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var clear bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(NOT tenant_consent_required AND tenant_consent_approvals = 0)
				FROM provider_breakglass_grants WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &clear); err != nil {
				t.Fatal(err)
			}
			if rows != want || !clear {
				t.Fatalf("0562 invented a recorded policy: rows=%d want=%d clear=%t", rows, want, clear)
			}
		})
}

// 0563 (M0066): existing command rows start with no delete tombstone.
func testMigration0563AttesterTrustCommandsStartWithoutTombstone(t *testing.T) {
	const stable = `SELECT tenant_id::text, source_id::text, event_id::text, event_type, status,
			COALESCE(projected_sequence::text, '')
		FROM workload_attester_trust_commands ORDER BY 1, 2`
	runPopulatedDefaultMigrationHarness(t, 563, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO workload_attester_trust_commands
					(tenant_id, source_id, event_id, event_type, event_time, binding_sha256,
					 request_binding, target_disabled, status, projected_sequence)
					VALUES ($1,$2,$3,'workload.attester_trust_source.revoked','2026-11-01T00:00:00Z',
					        repeat('a',64), repeat('b',64), true, 'completed', 7)`,
					tenantID, fmt.Sprintf("00000000-0000-4000-8563-%012d", i+1),
					fmt.Sprintf("00000000-0000-4000-8563-%012d", i+101)); err != nil {
					t.Fatalf("seed pre-0563 command for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows, atZero int
			if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE deleted_sequence = 0)
				FROM workload_attester_trust_commands WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &atZero); err != nil {
				t.Fatal(err)
			}
			if rows != want || atZero != want {
				t.Fatalf("0563 rows=%d at zero=%d, want %d of each", rows, atZero, want)
			}
		})
}

// 0565 (C0294): channels projected before the sealed column keep their clear
// endpoint and start with no sealed value, so delivery behaves as before.
func testMigration0565NotificationChannelEndpointStartsClear(t *testing.T) {
	const stable = `SELECT tenant_id::text, id, channel_type, label, endpoint_url, credential_ref
		FROM notification_channels ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 565, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO notification_channels
					(tenant_id, id, channel_type, label, endpoint_url, credential_ref,
					 enabled, created_at, updated_at)
					VALUES ($1,'slack','slack',$2,$3,'',true,
					 '2026-10-01T00:00:00Z'::timestamptz,
					 '2026-10-01T00:00:00Z'::timestamptz)`,
					tenantID, fmt.Sprintf("legacy slack %d", i),
					fmt.Sprintf("https://hooks.example.test/services/legacy%d", i)); err != nil {
					t.Fatalf("seed pre-0565 channel for %s: %v", tenantID, err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var rows int
			var clear bool
			if err := pool.QueryRow(ctx, `SELECT count(*), bool_and(octet_length(endpoint_url_sealed) = 0 AND endpoint_url LIKE 'https://hooks.example.test/services/%')
				FROM notification_channels WHERE tenant_id IN ($1,$2)`, tenantA, tenantB).Scan(&rows, &clear); err != nil {
				t.Fatal(err)
			}
			if rows != want || !clear {
				t.Fatalf("0565 sealed or rewrote a historical endpoint: rows=%d want=%d clear=%t", rows, want, clear)
			}
		})
}

// 0590 adds the sealed hash column and the secret purpose: an existing credential
// keeps its (schema 1) hash with no sealed hash, and an existing setup secret
// becomes the setup purpose with no subject.
func testMigration0590LocalCredentialsKeepTheirHash(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 590)
	dsn := createFreshMigrationDatabase(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect pre-0590 database: %v", err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for i, tenant := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO local_credentials (tenant_id, subject_ref, hash, set_at, change_digest)
			VALUES ($1, $2, $3, now(), '')`, tenant, strings.Repeat("a", 64), "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA"); err != nil {
			t.Fatalf("seed pre-0590 credential: %v", err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO setup_secrets (tenant_id, secret_id, secret_hash, issued_at, expires_at, delivery, status)
			VALUES ($1, $2, $3, now(), now() + interval '1 hour', 'file', 'active')`,
			tenant, "59000000-0000-4000-8000-00000000000"+string(rune('1'+i)), strings.Repeat("c", 64)); err != nil {
			t.Fatalf("seed pre-0590 setup secret: %v", err)
		}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	var kept, empty int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE hash LIKE '$argon2id$%'), count(*) FILTER (WHERE sealed_hash = ''::bytea)
		FROM local_credentials`).Scan(&kept, &empty); err != nil || kept != 2 || empty != 2 {
		t.Fatalf("0590 credentials kept=%d unsealed=%d, want 2 and 2 (err=%v)", kept, empty, err)
	}
	var setup int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM setup_secrets WHERE purpose = 'setup' AND subject_ref = '' AND status = 'active'`).Scan(&setup); err != nil || setup != 2 {
		t.Fatalf("0590 setup secrets purpose=setup rows=%d, want 2 (err=%v)", setup, err)
	}
	// A reset secret may now live beside the setup secret; a second active reset may not.
	insert := `INSERT INTO setup_secrets (tenant_id, secret_id, secret_hash, issued_at, expires_at, delivery, status, purpose, subject_ref)
		VALUES ($1, $2, $3, now(), now() + interval '1 hour', 'host', 'active', 'reset', $4)`
	if _, err := pool.Exec(ctx, insert, tenantA, "59000000-0000-4000-8000-000000000011", strings.Repeat("d", 64), strings.Repeat("a", 64)); err != nil {
		t.Fatalf("a reset secret beside the setup secret: %v", err)
	}
	if _, err := pool.Exec(ctx, insert, tenantA, "59000000-0000-4000-8000-000000000012", strings.Repeat("e", 64), strings.Repeat("a", 64)); err == nil {
		t.Fatal("two active reset secrets were allowed for one tenant")
	}
}

// Both earlier credential representations survive the populated upgrade. New
// event-bound rows must carry an event identity, including after ordinary updates.
func testMigration0593LocalCredentialSources(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 593)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const subjectRef = "same-subject-reference-in-both-tenants"
	const clear = "legacy-verifier-fixture"
	const sealed = "sealed-verifier-fixture"
	insert := `INSERT INTO local_credentials (tenant_id, subject_ref, hash, sealed_hash, set_at)
		VALUES ($1, $2, $3, $4, now())`
	if _, err := pool.Exec(ctx, insert, tenantA, subjectRef, clear, []byte{}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, insert, tenantB, subjectRef, "", []byte(sealed)); err != nil {
		t.Fatal(err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	check := func(tenant string, version int, eventID, expectedHash, expectedSealed string) {
		t.Helper()
		var matches bool
		err := pool.QueryRow(ctx, `SELECT source_schema=$3 AND source_event_id=$4 AND hash=$5 AND sealed_hash=$6
			FROM local_credentials WHERE tenant_id=$1 AND subject_ref=$2`, tenant, subjectRef, version, eventID, expectedHash, []byte(expectedSealed)).Scan(&matches)
		if err != nil || !matches {
			t.Fatalf("expected exact format %d and preserved verifier: match=%t error=%v", version, matches, err)
		}
	}
	check(tenantA, 1, "", clear, "")
	check(tenantB, 2, "", "", sealed)
	update := `UPDATE local_credentials SET source_schema=3, source_event_id=$3
		WHERE tenant_id=$1 AND subject_ref=$2`
	if _, err := pool.Exec(ctx, update, tenantB, subjectRef, ""); err == nil {
		t.Fatal("an event-bound verifier was accepted without its event identity")
	}
	if _, err := pool.Exec(ctx, update, tenantB, subjectRef, "source-event"); err != nil {
		t.Fatal(err)
	}
	check(tenantB, 3, "source-event", "", sealed)
	check(tenantA, 1, "", clear, "")
}

func testMigration0595SetupIssuerSelection(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 595)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	type oldPreference struct {
		tenant, name string
		done, backup bool
		day          int
	}
	previous := []oldPreference{{tenantA, "First tenant", true, false, 7}, {tenantB, "Second tenant", false, true, 1}}
	for _, pref := range previous {
		if _, err := pool.Exec(ctx, `INSERT INTO tenant_setup_preferences(tenant_id,organization_name,guide_complete,key_backup_confirmed,key_backup_reminder_day) VALUES ($1,$2,$3,$4,$5)`, pref.tenant, pref.name, pref.done, pref.backup, pref.day); err != nil {
			t.Fatal(err)
		}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	check := func(pref oldPreference, source, id string) {
		t.Helper()
		var got oldPreference
		var gotSource, gotID string
		if err := pool.QueryRow(ctx, `SELECT tenant_id::text, organization_name, guide_complete, key_backup_confirmed, key_backup_reminder_day, issuer_source, issuer_id FROM tenant_setup_preferences WHERE tenant_id=$1`, pref.tenant).Scan(&got.tenant, &got.name, &got.done, &got.backup, &got.day, &gotSource, &gotID); err != nil {
			t.Fatal(err)
		}
		if got != pref || gotSource != source || gotID != id {
			t.Fatalf("after migration got %+v with issuer (%q,%q), want %+v with (%q,%q)", got, gotSource, gotID, pref, source, id)
		}
	}
	for _, pref := range previous {
		check(pref, "", "")
	}
	for _, pair := range []struct {
		source, id string
		valid      bool
	}{
		{"deferred", "issuer", false}, {"", "issuer", false}, {"other", "issuer", false}, {"private", "", false}, {"external", "", false},
		{"private", "private-id", true}, {"external", "external-id", true}, {"deferred", "", true},
	} {
		_, err := pool.Exec(ctx, `UPDATE tenant_setup_preferences SET issuer_source=$2, issuer_id=$3 WHERE tenant_id=$1`, tenantA, pair.source, pair.id)
		if (err == nil) != pair.valid {
			t.Fatalf("issuer (%q,%q) valid=%t error=%v", pair.source, pair.id, pair.valid, err)
		}
		if pair.valid {
			check(previous[0], pair.source, pair.id)
		} else {
			check(previous[0], "", "")
		}
		check(previous[1], "", "")
	}
}

// Existing administrators must retain access after an upgrade. A policy row
// appears only when the tenant actually records a setting change.
func testMigration0596LocalSigninPolicy(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 596)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for _, tenant := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO local_credentials (tenant_id,subject_ref,hash,sealed_hash,set_at,source_schema,source_event_id)
			VALUES ($1,'existing-administrator','',$2,now(),3,$3)`, tenant, []byte("opaque-verifier-fixture"), "claim-"+tenant); err != nil {
			t.Fatal(err)
		}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	check := func(tenant string, want bool) {
		t.Helper()
		var enabled, original bool
		if err := pool.QueryRow(ctx, `SELECT COALESCE((SELECT enabled FROM tenant_local_signin_policy WHERE tenant_id=$1),true),
			EXISTS(SELECT 1 FROM local_credentials WHERE tenant_id=$1 AND subject_ref='existing-administrator'
			AND source_schema=3 AND source_event_id=$2 AND sealed_hash=$3)`, tenant, "claim-"+tenant, []byte("opaque-verifier-fixture")).Scan(&enabled, &original); err != nil || enabled != want || !original {
			t.Fatalf("tenant policy enabled=%t want=%t, original credential retained=%t, error=%v", enabled, want, original, err)
		}
	}
	check(tenantA, true)
	check(tenantB, true)
	stmt := `INSERT INTO tenant_local_signin_policy(tenant_id,enabled,last_disabled_id,event_sequence,last_disabled_sequence) VALUES($1,false,$2,20,$3)`
	for _, bad := range []struct {
		id  string
		seq int
	}{{"", 20}, {"disable", 21}, {"disable", -1}} {
		if _, err := pool.Exec(ctx, stmt, tenantA, bad.id, bad.seq); err == nil {
			t.Fatal("accepted invalid disable receipt", bad)
		}
	}
	if _, err := pool.Exec(ctx, stmt, tenantA, "disable", 20); err != nil {
		t.Fatal(err)
	}
	check(tenantA, false)
	check(tenantB, true)
}

func testMigration0597PasskeyChallenges(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 597)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for _, tenant := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO local_credentials (tenant_id,subject_ref,hash,sealed_hash,set_at,source_schema,source_event_id)
			VALUES ($1,'existing-administrator','',$2,now(),3,$3)`, tenant, []byte("opaque-verifier-fixture"), "claim-"+tenant); err != nil {
			t.Fatal(err)
		}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	for _, tenant := range []string{tenantA, tenantB} {
		var pending int
		var retained bool
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM webauthn_challenges WHERE tenant_id=$1),
			EXISTS(SELECT 1 FROM local_credentials WHERE tenant_id=$1 AND subject_ref='existing-administrator'
			AND source_event_id=$2 AND sealed_hash=$3 AND source_schema=3)`, tenant, "claim-"+tenant, []byte("opaque-verifier-fixture")).Scan(&pending, &retained); err != nil || pending != 0 || !retained {
			t.Fatalf("upgrade: pending=%d original verifier=%v error=%v", pending, retained, err)
		}
	}
	const statement = `INSERT INTO webauthn_challenges(tenant_id,id,purpose,binding,command_id,subject_ref,rp_id,origin,user_handle,nonce,expires_at)
		VALUES($1,gen_random_uuid(),$2,$3,gen_random_uuid(),$4,'console.example.org','https://console.example.org',$5,$6,statement_timestamp()+$7::interval)`
	opaque := make([]byte, 32)
	for _, tc := range []struct {
		purpose, subject string
		handle, nonce    []byte
		ttl              string
		allowed          bool
	}{
		{"login", "", nil, opaque, "5 minutes", true},
		{"register", "subject-reference", opaque, opaque, "5 minutes", true},
		{"login", "subject-reference", nil, opaque, "5 minutes", false},
		{"register", "subject-reference", nil, opaque, "5 minutes", false},
		{"login", "", nil, opaque, "6 minutes", false},
		{"login", "", nil, opaque[:8], "5 minutes", false},
	} {
		_, err := pool.Exec(ctx, statement, tenantA, tc.purpose, opaque, tc.subject, tc.handle, tc.nonce, tc.ttl)
		if tc.allowed != (err == nil) {
			t.Fatalf("%s ttl=%s handle bytes=%d nonce bytes=%d: %v", tc.purpose, tc.ttl, len(tc.handle), len(tc.nonce), err)
		}
	}
}

func testMigration0598LocalPasskeyAccounts(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 598)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	for _, tenant := range []string{tenantA, tenantB} {
		for _, ref := range []string{"old-account", "other-account"} {
			if _, err := pool.Exec(ctx, `INSERT INTO local_credentials(tenant_id,subject_ref,hash,sealed_hash,set_at,source_schema,source_event_id)
				VALUES($1,$2,'',$3,now(),3,$4)`, tenant, ref, []byte("original verifier"), "source-"+tenant+"-"+ref); err != nil {
				t.Fatal(err)
			}
		}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	handle := make([]byte, 32)
	putAccount := func(tenant, rp, ref string, handle []byte) error {
		_, err := pool.Exec(ctx, `INSERT INTO local_passkey_accounts(tenant_id,rp_id,subject_ref,user_handle) VALUES($1,$2,$3,$4)`, tenant, rp, ref, handle)
		return err
	}
	putKey := func(tenant, rp, ref string, id []byte, source string) error {
		_, err := pool.Exec(ctx, `INSERT INTO local_passkeys(tenant_id,rp_id,subject_ref,credential_id,sealed_verifier,source_event_id,signature_count,registered_at,registration_sequence)
		VALUES($1,$2,$3,$4,$5,$6,0,now(),10)`, tenant, rp, ref, id, []byte("sealed public verifier"), source)
		return err
	}
	const rp = "console.example.org"
	for _, tenant := range []string{tenantA, tenantB} {
		var existing, keys int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM local_credentials WHERE tenant_id=$1 AND sealed_hash=$2),
			(SELECT count(*) FROM local_passkeys WHERE tenant_id=$1)`, tenant, []byte("original verifier")).Scan(&existing, &keys); err != nil || existing != 2 || keys != 0 {
			t.Fatalf("upgrade credentials=%d passkeys=%d err=%v", existing, keys, err)
		}
		if err := putAccount(tenant, rp, "old-account", handle); err != nil {
			t.Fatal(err)
		}
		for _, id := range []byte{1, 2} {
			if err := putKey(tenant, rp, "old-account", []byte{id}, fmt.Sprintf("source-%s-%d", tenant, id)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := putAccount(tenantA, rp, "other-account", handle); err == nil {
		t.Fatal("same handle identified two people on one relying party")
	}
	if err := putAccount(tenantA, "renamed.example.org", "old-account", handle); err != nil {
		t.Fatal(err)
	}
	other := append([]byte(nil), handle...)
	other[0] = 1
	if err := putAccount(tenantA, rp, "other-account", other); err != nil {
		t.Fatal(err)
	}
	if err := putKey(tenantA, rp, "other-account", []byte{1}, "different-source"); err == nil {
		t.Fatal("credential reassigned to another account")
	}
	if _, err := pool.Exec(ctx, `DELETE FROM local_credentials WHERE tenant_id=$1 AND subject_ref=$2`, tenantA, "old-account"); err != nil {
		t.Fatal(err)
	}
	for tenant, want := range map[string]int{tenantA: 0, tenantB: 2} {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM local_passkeys WHERE tenant_id=$1`, tenant).Scan(&n); err != nil || n != want {
			t.Fatalf("remaining credentials: %d want %d error %v", n, want, err)
		}
	}
}

func testMigration0599AdministratorInvitations(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 599)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	insert := func(tenant, ref string, schema int, id string) error {
		_, err := pool.Exec(ctx, `INSERT INTO local_credentials(tenant_id,subject_ref,hash,sealed_hash,set_at,source_schema,source_event_id)
		    VALUES($1,$2,'',$3,now(),$4,$5)`, tenant, ref, []byte("sealed fixture"), schema, id)
		return err
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if err := insert(tenant, "original", 3, "original-source"); err != nil {
			t.Fatal(err)
		}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	for _, tenant := range []string{tenantA, tenantB} {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM local_credentials WHERE tenant_id=$1 AND subject_ref='original'
		    AND source_schema=3 AND source_event_id='original-source' AND sealed_hash=$2`, tenant, []byte("sealed fixture")).Scan(&n); err != nil || n != 1 {
			t.Fatalf("preserved credentials=%d err=%v", n, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM administrator_invitations WHERE tenant_id=$1`, tenant).Scan(&n); err != nil || n != 0 {
			t.Fatalf("upgrade invitations=%d err=%v", n, err)
		}
		if err := insert(tenant, "invited", 4, "invitation-event"); err != nil {
			t.Fatal(err)
		}
		if err := insert(tenant, "missing-source", 4, ""); err == nil {
			t.Fatal("accepted an unbound invitation credential")
		}
	}
}

// Existing alerts must retain their original recipient, deadline and retry state.
// The new interim responder policy only applies to explicitly routed messages.
func testMigration0636RetainsExpiryRouting(t *testing.T) {
	const stable = `SELECT (to_jsonb(o) - 'expiry_interim')::text FROM outbox o ORDER BY tenant_id, id`
	runPopulatedDefaultMigrationHarness(t, 636, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			seedOutboxClaimContent(t, ctx, pool)
			for i, tenantID := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO outbox
                    (tenant_id,destination,payload,idempotency_key,status,attempts,expiry_due_at,
                     expiry_responder_ref,expiry_certificate_id,expiry_identity_id,expiry_owner_since_seq)
                    VALUES ($1,'notification.expiry_owner',$2,'historical-owner','pending',1,
                            '2026-12-19T23:00:00Z',$3,$4,$5,$6)`,
					tenantID, []byte(`{"message":"renew"}`), fmt.Sprintf("responder-%d", i), tenantID, tenantID, 42+i); err != nil {
					t.Fatalf("seed pre-0636 owner alert: %v", err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var original, policies int
			err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE expiry_interim IS FALSE),
                    (SELECT count(*) FROM expiry_interim_responders) FROM outbox`).Scan(&original, &policies)
			if err != nil || original != want || policies != 0 {
				t.Fatalf("0636 unchanged routing on %d/%d deliveries, interim policies=%d: %v", original, want, policies, err)
			}
			var interim bool
			if err := pool.QueryRow(ctx, `INSERT INTO outbox (tenant_id,destination,payload,idempotency_key,status)
              VALUES ($1,'notification.expiry_owner',$2,'new-owner','pending') RETURNING expiry_interim`, tenantB, []byte("{}")).Scan(&interim); err != nil || interim {
				t.Fatalf("0636 ordinary new owner message interim=%t: %v", interim, err)
			}
		})
}

// Nobody was asked about the form of the value when these schedules were made, so none of them
// has accepted that it changes. Everything else in them stays, a recorded failure among it.
func testMigration0647AcceptsNoChangeOfForm(t *testing.T) {
	stable := fmt.Sprintf(`SELECT (to_jsonb(s) - 'value_form_accepted')::text
        FROM secret_rotation_schedules s WHERE tenant_id IN ('%s','%s') ORDER BY tenant_id, id`, tenantA, tenantB)
	runPopulatedDefaultMigrationHarness(t, 647, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for _, tenant := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO secret_rotation_schedules
                    (tenant_id, id, name, provider, secret_key, old_ref, interval_seconds, enabled, next_run_at, last_run_status, last_error, created_at, updated_at)
                    VALUES ($1, gen_random_uuid(), 'daily', 'static:db', 'db/app', 'app_a', 86400, true, now(), 'failed', 'scheduled rotation failed', now(), now()),
                           ($1, gen_random_uuid(), 'paused', 'static:db', 'db/other', 'other_a', 3600, false, now(), '', '', now(), now())`, tenant); err != nil {
					t.Fatalf("seed pre-0647 schedules: %v", err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var asked int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM secret_rotation_schedules WHERE tenant_id IN ($1,$2) AND NOT value_form_accepted`, tenantA, tenantB).Scan(&asked); err != nil || asked != want {
				t.Fatalf("0647 left %d of %d schedules without an acceptance: %v", asked, want, err)
			}
		})
}

// Commands that are under way when the column arrives keep their attempts, and none of
// those counts as spent on an outage.
func testMigration0643CountsNoEarlierOutage(t *testing.T) {
	stable := fmt.Sprintf(`SELECT (to_jsonb(o) - 'outage_attempts')::text
        FROM outbox o WHERE tenant_id IN ('%s','%s') ORDER BY id`, tenantA, tenantB)
	runPopulatedDefaultMigrationHarness(t, 643, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			for _, tenant := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, attempts)
                    VALUES ($1, 'ca.issue', '{}', 'waiting', 'pending', 3), ($1, 'ca.renew', '{}', 'ended', 'failed', 10)`, tenant); err != nil {
					t.Fatalf("seed pre-0643 commands: %v", err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var none int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id IN ($1,$2) AND outage_attempts = 0`, tenantA, tenantB).Scan(&none); err != nil || none != want {
				t.Fatalf("0643 left %d of %d commands without an outage: %v", none, want, err)
			}
		})
}

func testMigration0624PAMPersonalSessionsRequireOptIn(t *testing.T) {
	stable := fmt.Sprintf(`SELECT (to_jsonb(p) - 'allow_personal_sessions')::text
        FROM pam_targets p WHERE tenant_id IN ('%s','%s') ORDER BY tenant_id, target_type, id`, tenantA, tenantB)
	runPopulatedDefaultMigrationHarness(t, 624, stable,
		func(ctx context.Context, pool *pgxpool.Pool) {
			// The same target name may be active in one tenant and disabled in another.
			for _, tenant := range []string{tenantA, tenantB} {
				if _, err := pool.Exec(ctx, `INSERT INTO pam_targets
                    (tenant_id, target_type, id, provider_id, allowed_roles, enabled, registered_by, registered_at,
                     disabled_by, disabled_reason, disabled_at, folder)
                    VALUES ($1, 'postgres', 'reports', 'database', ARRAY['readonly'], $2, 'operator', now(),
                        CASE WHEN $2 THEN '' ELSE 'owner' END, CASE WHEN $2 THEN '' ELSE 'retired' END,
                        CASE WHEN $2 THEN NULL ELSE now() END, 'finance')`, tenant, tenant == tenantA); err != nil {
					t.Fatalf("seed pre-0624 target: %v", err)
				}
			}
		},
		func(ctx context.Context, pool *pgxpool.Pool, want int) {
			var optedOut int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM pam_targets
                WHERE tenant_id IN ($1,$2) AND allow_personal_sessions IS FALSE`, tenantA, tenantB).Scan(&optedOut); err != nil || optedOut != want {
				t.Fatalf("0624 stored false for %d of %d existing targets: %v", optedOut, want, err)
			}

			// A legacy snapshot supplies NULL for the missing field. Only explicit
			// opt-in may enable personal access, including for new registrations.
			if _, err := pool.Exec(ctx, `INSERT INTO pam_targets
                (tenant_id, target_type, id, registered_by, registered_at, allow_personal_sessions)
                VALUES ($1, 'postgres', 'restored', 'operator', now(), NULL),
                       ($1, 'postgres', 'new', 'operator', now(), DEFAULT),
                       ($2, 'postgres', 'new', 'operator', now(), true)`, tenantA, tenantB); err != nil {
				t.Fatalf("insert restored and new PAM targets: %v", err)
			}
			// The store reads the columns that a later migration adds to this table.
			_, later := splitMigrationsAtVersion(t, 678)
			applyMigrationFiles(t, ctx, pool, []migrationFile{later})
			st, err := corestore.Open(ctx, pool.Config().ConnString())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			for _, tc := range []struct {
				tenant, id        string
				enabled, personal bool
			}{
				{tenantA, "reports", true, false},
				{tenantB, "reports", false, false},
				{tenantA, "restored", true, false},
				{tenantA, "new", true, false},
				{tenantB, "new", true, true},
			} {
				got, err := st.GetPAMTarget(ctx, tc.tenant, "postgres", tc.id)
				if err != nil || got.TenantID != tc.tenant || got.Enabled != tc.enabled || got.AllowPersonalSessions != tc.personal {
					t.Fatalf("0624 target %+v: tenant=%s enabled=%t personal=%t err=%v", tc, got.TenantID, got.Enabled, got.AllowPersonalSessions, err)
				}
			}
		})
}

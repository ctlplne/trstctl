// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const addedColumnTenant = "66690000-0000-4000-8000-000000000001"

// addedColumnKeepsRows proves that a migration which only adds a column leaves the rows that a
// table held before as they were, and that such a row claims nothing in the new column. Each seed
// is one statement with the tenant as its only parameter.
func addedColumnKeepsRows(t *testing.T, version int, table, column, want string, seeds ...string) {
	t.Helper()
	addedColumnsKeepRows(t, version, table, map[string]string{column: want}, seeds...)
}

// addedColumnsKeepRows is addedColumnKeepsRows for the columns of one migration, each with the
// value that a row from before it holds.
func addedColumnsKeepRows(t *testing.T, version int, table string, columns map[string]string, seeds ...string) {
	t.Helper()
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, version)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range append([]string{`SELECT set_config('trstctl.tenant_id',$1,true)`}, seeds...) {
		if _, err := tx.Exec(ctx, seed, addedColumnTenant); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	rows := fmt.Sprintf(`SELECT (to_jsonb(r)-'{%s}'::text[])::text FROM %s r ORDER BY 1`, strings.Join(slices.Sorted(maps.Keys(columns)), ","), table)
	count, sum := checksumQuery(t, ctx, pool, rows)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, rows); count == 0 || n != count || after != sum {
		t.Errorf("%04d changed %s: %d/%s before, %d/%s after", version, table, count, sum, n, after)
	}
	for column, want := range columns {
		var values string
		if err := pool.QueryRow(ctx, fmt.Sprintf(`SELECT string_agg(DISTINCT coalesce(%s::text, 'null'), ',') FROM %s`, column, table)).Scan(&values); err != nil || strings.TrimSpace(values) != want {
			t.Errorf("rows from before %04d hold %q in %s (%v), want %q", version, values, column, err, want)
		}
	}
}

// 0677 keeps where a scan read another certificate in place of one. No certificate from before it
// was replaced that way, and none has an owner proposed.
func TestMigration0677KeepsCertificatesAndProposesNoOwner(t *testing.T) {
	addedColumnsKeepRows(t, 677, "certificates", map[string]string{"replaced_at_address": "", "replaced_at": "null", "replaced_by_fingerprint": "", "proposed_owner_id": "null"},
		`INSERT INTO tenants (tenant_id, name) VALUES ($1, 'estate') ON CONFLICT DO NOTHING`,
		`INSERT INTO certificates (id, tenant_id, subject, sans, fingerprint, source, status, deployment_location, not_before, not_after)
		 SELECT md5('0677-' || n)::uuid, $1, 'CN=site-' || n, ARRAY['site-' || n || '.test'], 'fp-0677-' || n, 'discovery:network',
		        CASE WHEN n = 1 THEN 'superseded' ELSE 'active' END, '203.0.113.5:443', now() - interval '80 days', now() + interval '10 days' FROM generate_series(1, 3) n`)
}

// 0663 takes the roots of trust stores out of the certificates in use, in every tenant, and
// leaves one that a server presents, one that a person imported and one that is revoked alone.
func TestMigration0663TakesTrustAnchorsOutOfUse(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 663)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const other = "66690000-0000-4000-8000-000000000002"
	want := map[string]string{}
	for n, tc := range []struct{ tenant, label, source, status, seen, want string }{
		{addedColumnTenant, "root", "discovery:agent:trust-store", "active", "", "trust_anchor"},
		{addedColumnTenant, "served", "discovery:agent:trust-store", "active", "network:203.0.113.9:443", "active"},
		{addedColumnTenant, "in-a-file", "discovery:agent:trust-store", "active", "filesystem:/etc/ssl/certs/root.pem", "trust_anchor"},
		{addedColumnTenant, "revoked", "discovery:agent:trust-store", "revoked", "", "revoked"},
		{addedColumnTenant, "imported", "import", "active", "", "active"},
		{other, "other-tenant", "discovery:agent:trust-store", "active", "", "trust_anchor"},
	} {
		fingerprint := fmt.Sprintf("%064x", n+1)
		want[fingerprint] = tc.want
		statements := []struct {
			sql  string
			args []any
		}{
			{`SELECT set_config('trstctl.tenant_id', $1, true)`, []any{tc.tenant}},
			{`INSERT INTO certificates (id, tenant_id, subject, sans, fingerprint, source, status) VALUES (gen_random_uuid(), $1, $2, '{}', $3, $4, $5)`,
				[]any{tc.tenant, tc.label, fingerprint, tc.source, tc.status}},
		}
		if tc.seen != "" {
			source := fmt.Sprintf("66690000-0000-4000-8000-0000000001%02d", n)
			run := fmt.Sprintf("66690000-0000-4000-8000-0000000002%02d", n)
			statements = append(statements, []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO discovery_sources (id, tenant_id, kind, name, config, created_at, updated_at) VALUES ($1, $2, 'network', $3, '{}', now(), now())`, []any{source, tc.tenant, tc.label}},
				{`INSERT INTO discovery_runs (id, tenant_id, source_id, status, requested_by, created_at) VALUES ($1, $2, $3, 'succeeded', 'test', now())`, []any{run, tc.tenant, source}},
				{`INSERT INTO discovery_findings (id, tenant_id, run_id, source_id, kind, ref, provenance, fingerprint, metadata, discovered_at)
				  VALUES (gen_random_uuid(), $1, $2, $3, 'x509_certificate', $4, $5, $6, '{}', now())`, []any{tc.tenant, run, source, tc.label, tc.seen, fingerprint}},
			}...)
		}
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			for _, statement := range statements {
				if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", tc.label, err)
		}
	}
	rows := `SELECT (to_jsonb(c)-'status')::text FROM certificates c ORDER BY fingerprint`
	count, sum := checksumQuery(t, ctx, pool, rows)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, rows); n != count || after != sum {
		t.Errorf("0663 changed more than the state: %d/%s before, %d/%s after", count, sum, n, after)
	}
	for fingerprint, status := range want {
		var got string
		if err := pool.QueryRow(ctx, `SELECT status FROM certificates WHERE fingerprint = $1`, fingerprint).Scan(&got); err != nil || got != status {
			t.Errorf("certificate %s is %q (%v), want %q", fingerprint[60:], got, err, status)
		}
	}
}

// 0662 keeps the reviewed settings of a ceremony. One from before it holds none, and is judged by
// its purpose alone.
func TestMigration0662KeepsCeremonies(t *testing.T) {
	addedColumnKeepsRows(t, 662, "ca_key_ceremonies", "reviewed", "",
		`INSERT INTO ca_key_ceremonies (id, tenant_id, purpose, threshold, status, created_at)
		 VALUES ('66690000-0000-4000-8000-0000000000c1', $1, 'create-root:sha256:one', 2, 'pending', '2026-12-01T00:00:00Z')`)
}

// 0664 keeps the rows of an import from another product. One from before it names no environment.
func TestMigration0664KeepsImportedRows(t *testing.T) {
	addedColumnKeepsRows(t, 664, "switching_import_rows", "environment", "",
		`INSERT INTO switching_imports (id, tenant_id, name, format, preview_digest, rows_total, status, created_by, created_at, event_sequence)
		 VALUES ('66690000-0000-4000-8000-0000000000d1', $1, 'export', 'trstctl.switching-export/v1', 'sha256:one', 1, 'recording', 'ana', '2026-12-01T00:00:00Z', 1)`,
		`INSERT INTO switching_import_rows (tenant_id, import_id, row_number, outcome, application, owner_email, event_sequence)
		 VALUES ($1, '66690000-0000-4000-8000-0000000000d1', 1, 'mapped', 'shop', 'ana@example.test', 1)`)
}

// 0678 lets a registered target be changed. One from before it is at its first revision and was
// never changed.
func TestMigration0678KeepsTargetsAtTheirFirstRevision(t *testing.T) {
	addedColumnsKeepRows(t, 678, "pam_targets", map[string]string{"revision": "1", "updated_at": "null"},
		`INSERT INTO pam_targets (tenant_id, target_type, id, provider_id, allowed_roles, registered_by, registered_at)
		 VALUES ($1, 'postgres', 'orders', 'pg-orders', '{readonly}', 'op@example.test', '2026-12-01T08:00:00Z')`,
		`INSERT INTO pam_targets (tenant_id, target_type, id, host, port, principals, registered_by, registered_at)
		 VALUES ($1, 'ssh', 'bastion', 'bastion.internal', 22, '{deploy}', 'op@example.test', '2026-12-01T08:00:00Z')`)
}

// 0681 counts how often a retirement was tried again. A rotation from before it was tried once.
func TestMigration0681KeepsRotationsWithoutAnotherTry(t *testing.T) {
	addedColumnKeepsRows(t, 681, "secret_static_rotation_commands", "retire_attempt", "0",
		`INSERT INTO secret_static_rotation_commands
		 (tenant_id, id, tenant_epoch, provider, provider_type, secret_key, old_ref, new_ref, phase, expected_version, result_version,
		  sealed_new, verify_mode, idempotency_key_digest, request_binding, created_at, updated_at, terminal_at)
		 VALUES ($1, '66690000-0000-4000-8000-0000000000e1', 'epoch-1', 'pg-main', 'postgresql', 'db/reporting', 'role:old', 'role:new',
		  'retire_pending', 2, 3, '\x0102'::bytea, 'connected', repeat('a', 64), repeat('b', 64),
		  '2026-12-01T08:00:00Z', '2026-12-01T08:05:00Z', '2026-12-01T08:05:00Z')`)
}

// 0697 lets a tenant say what a provider's staff may do. One from before it allows no role, sets no
// longer life for a token of the host, and has seen no work session.
func TestMigration0697KeepsWhatTheProviderMayDo(t *testing.T) {
	addedColumnsKeepRows(t, 697, "tenant_provider_permissions", map[string]string{"work_roles": "[]", "max_host_token_hours": "0", "work": "[]"},
		`INSERT INTO tenant_provider_permissions (tenant_id, operations, set_by, set_at)
		 VALUES ($1, '{"export": "refuse"}', 'ana@example.test', '2026-12-01T08:00:00Z')`)
}

// 0698 ends an enrollment token with the work session that made it. One from before it was made in
// none.
func TestMigration0698KeepsEnrollmentTokens(t *testing.T) {
	addedColumnKeepsRows(t, 698, "agent_bootstrap_tokens", "provider_work_id", "",
		`INSERT INTO agent_bootstrap_tokens (id, tenant_id, token_hash, expires_at)
		 VALUES ('66690000-0000-4000-8000-0000000000f1', $1, repeat('c', 64), '2026-12-31T08:00:00Z')`)
}

// 0699 and 0704 keep what a person reads beside an approval request. One from before them has no
// plain words and no signing request.
func TestMigrations0699And0704KeepApprovalRequests(t *testing.T) {
	const request = `INSERT INTO operation_approval_requests (tenant_id, id, intent_digest, resource_kind, resource_id, resource_name, action,
		 requester, from_state, to_state, target_version, reason, required_approvals, status, created_at, updated_at, expires_at)
		 VALUES ($1, '66690000-0000-4000-8000-0000000000f2', 'sha256:one', 'managed_key', 'key-1', 'key-1', 'rotate', 'ana@example.test',
		 'active', 'rotated', 1, 'yearly', 1, 'pending', '2026-12-01T08:00:00Z', '2026-12-01T08:00:00Z', '2026-12-02T08:00:00Z')`
	addedColumnKeepsRows(t, 699, "operation_approval_requests", "facts", "[]", request)
	addedColumnKeepsRows(t, 704, "operation_approval_requests", "subject_csr_pem", "null", request)
}

// 0701 binds an agent ID to the trust source that verified it. One from before it names none, and
// takes the source of its workload's next proof.
func TestMigration0701KeepsAgentIDs(t *testing.T) {
	addedColumnKeepsRows(t, 701, "broker_agents", "trust_source", "",
		`INSERT INTO broker_agents (tenant_id, agent_key, agent_id, state, method, subject, issuer, updated_at, revision, event_sequence)
		 VALUES ($1, 'build', 'build', 'active', 'k8s_sat', 'system:serviceaccount:ci:build', 'https://kubernetes.default.svc', '2026-12-01T08:00:00Z', 1, 7)`)
}

// 0714 names who answers for a key for an assistant. A token from before it is an access key and
// names none.
func TestMigration0714KeepsTokensAndNamesNoOwner(t *testing.T) {
	addedColumnKeepsRows(t, 714, "api_tokens", "owner_id", "",
		`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, scopes)
		 VALUES ('66690000-0000-4000-8000-0000000000f3', $1, 'pre-714', 'cluster-issuer', ARRAY['certs:read'])`)
}

// 0715 keeps what a receiver answered when it refused a command, and lets a sync hold a value that
// somebody changed at the target. Earlier commands were refused by nobody, and an earlier sync goes
// on writing its value.
func TestMigration0715KeepsCommandsAndSyncs(t *testing.T) {
	addedColumnsKeepRows(t, 715, "outbox", map[string]string{"refusals": "0", "refusal_reason": ""},
		`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key) VALUES ($1, 'secret.sync', '\x7b7d', 'pre-715')`)
	addedColumnKeepsRows(t, 715, "secret_scoped_syncs", "hold_outside_change", "false",
		`INSERT INTO secret_scoped_syncs (tenant_id, id, name, source_prefix, target, created_at, updated_at, event_sequence)
		 VALUES ($1, '66690000-0000-4000-8000-0000000000f4', 'shop', 'shop/', 'aws', '2026-12-01T08:00:00Z', '2026-12-01T08:00:00Z', 9)`)
}

// An agent certificate recorded before its use was counted may have been used, so
// a second renewal of its predecessor must not end it.
func TestMigration0722CountsEarlierAgentCertificatesAsUsed(t *testing.T) {
	addedColumnKeepsRows(t, 722, "agent_certificate_bindings", "used", "true",
		`INSERT INTO agent_certificate_bindings (tenant_id, agent_id, serial, fingerprint, not_after, event_seq)
		 VALUES ($1, '66690000-0000-4000-8000-0000000000f5', '0a', 'aa', '2027-01-01T00:00:00Z', 9)`)
}

// A rule set before keys rested keeps its limits and takes the default of 30 days.
func TestMigration0723KeepsThePersonalKeyRule(t *testing.T) {
	addedColumnKeepsRows(t, 723, "tenant_personal_keys", "sign_in_max_age_seconds", "2592000",
		`INSERT INTO tenant_personal_keys (tenant_id, enabled, max_lifetime_seconds, set_by, set_at)
		 VALUES ($1, true, 86400, 'admin', '2026-12-01T08:00:00Z')`)
}

// A rule set before people made keys for their assistants allows keys that only read.
func TestMigration0728LetsAssistantKeysRead(t *testing.T) {
	addedColumnKeepsRows(t, 728, "tenant_personal_keys", "assistant_keys", "read",
		`INSERT INTO tenant_personal_keys (tenant_id, enabled, max_lifetime_seconds, set_by, set_at)
		 VALUES ($1, true, 86400, 'admin', '2026-12-01T08:00:00Z')`)
}

// An emergency certificate that was reconciled before has no serial recorded, and nobody
// asked to revoke it.
func TestMigration0726KeepsEmergencyCertificates(t *testing.T) {
	addedColumnsKeepRows(t, 726, "breakglass_offline_receipts", map[string]string{
		"serial": "", "revocation_requested_at": "null", "revocation_requested_by": "", "revocation_note": "",
	}, `INSERT INTO breakglass_offline_receipts (tenant_id, request_id, subject, requester_named, approvals, fingerprint, issued_at, not_after, event_sequence)
		 VALUES ($1, 'emergency-1', 'CN=db.internal', true, '{alice,bob}', 'aa', '2026-12-01T08:00:00Z', '2026-12-02T08:00:00Z', 9)`)
}

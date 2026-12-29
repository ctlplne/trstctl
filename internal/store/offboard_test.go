// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const (
	tenantA = "11111111-1111-1111-1111-111111111111"
	tenantB = "22222222-2222-2222-2222-222222222222"
)

var testDSN string

// TestMain starts one real embedded PostgreSQL for the store integration tests
// (no external service, no mocks) so OffboardTenant's RLS-scoped erase is exercised
// against the same FORCE-d row-level security the product runs under.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "trstctl-store-pg")
	if err != nil {
		panic(err)
	}
	port := freePort()
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		Version(embeddedpostgres.V16).
		Port(uint32(port)). // #nosec G115 -- bounded fixture/corpus value packing inside a test (CWE-190)
		RuntimePath(dir + "/rt").
		DataPath(dir + "/data").
		BinariesPath(dir + "/bin"). // per-package, not a shared /tmp dir: parallel `go test ./...` packages race the file-by-file extraction into a shared BinariesPath
		Logger(io.Discard).
		StartTimeout(60 * time.Second))
	if err := pg.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "embedded postgres start:", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	testDSN = fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres", port)
	if err := os.Setenv("TRSTCTL_STORE_TEST_DSN", testDSN); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = pg.Stop()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(ctx, testDSN)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	// Per-test isolation: the package shares one database, so reset every
	// tenant-scoped table (and the operational tables) between tests.
	if _, err := s.SystemPool().Exec(ctx,
		`TRUNCATE trstctl_recovery.restore_activity_tokens, trstctl_recovery.restore_markers, trstctl_recovery.restore_notices,
		          trstctl_recovery.raw_history_journal, trstctl_recovery.restore_outbox_pairs,
		          trstctl_recovery.recovery_pair_proofs, trstctl_recovery.tenant_key_domain_snapshots,
		          mdm_scep_nonce_fences, approved_target_event_fences, code_signing_operations,
		          application_secret_mutation_fences,
		          application_secret_tenant_epochs, application_secret_mutation_receipts, application_secret_rewrap_gates,
		          privacy_subject_erasures, privacy_subject_erasure_preparations, privacy_subject_erasure_operations,
		          secret_sync_jobs, dynamic_secret_operations, dynamic_secret_leases,
		          slack_installs, pam_recording_uploads, pam_session_recording_chunks, pam_session_recordings,
		          secret_rotation_schedule_ticks, secret_static_rotation_commands,
		          install_state, setup_secrets, local_credentials, local_signin_attempts, local_credential_recovery_receipts,
		          tenant_setup_preferences, tenant_single_operator, tenant_local_signin_policy, webauthn_challenges, administrator_invitations, local_passkey_revocations, local_passkeys, local_passkey_accounts,
		          tenants, tenant_key_domains, projection_tenant_quarantines, deployment_kek_domain, idempotency_keys, outbox, rate_limits,
		          acme_nonces, acme_finalize_claims,
		          enrollment_diagnostic_observations, enrollment_diagnostics, migration_runs,
		          audit_feed_deliveries, audit_feed_destinations,
		          owners, issuers, identities, identity_transitions, deployment_targets,
		          acme_upstream_authorizations, acme_upstream_ari,
		          kubernetes_controller_posture, kubernetes_certificate_provenance,
		          agents, agent_upgrade_campaigns, agent_certificate_bindings, agent_bootstrap_tokens, agent_job_receipts, agent_job_attempt_bindings, agent_job_operator_releases, agent_job_credential_redemptions, kubernetes_controller_posture, kubernetes_cluster_controllers, policy_bindings, tenant_members, sso_people, attestations, api_tokens, certificates, certificate_metadata_watermarks, certificate_metadata_receipts,
		          ca_authorities, ca_signer_handle_claims, ca_key_ceremonies, ca_ceremony_approvals, ca_ceremony_effect_commands, ca_cross_sign_receipts, breakglass_issue_receipts, breakglass_authority_receipts,
		          ca_issued_certs, ca_crls, ca_crl_parts, ca_ocsp_responders, ssh_keys, ct_watched_domains, ct_log_checkpoints,
		          discovery_findings, notification_channels, notification_reads, notification_responses, expiry_interim_responders, notification_threshold_deliveries,
		          notification_test_operations, notification_delivery_receipts, discovery_runs, discovery_schedules, discovery_sources,
			          pam_sessions, incident_executions, nhi_access_review_campaigns, nhi_access_review_items,
			          crypto_assets, credentials, audit_checkpoints, certificate_profiles, secret_sync_workload_identity_sources, workload_attester_trust_sources,
			          notification_routing_policies,
			          connector_delivery_receipts, lifecycle_rotation_runs, remediation_playbook_runs, incident_fleet_reissuance_runs,
		          secret_store_tombstone_versions, secret_store_tombstones,
		          secret_store_versions, secret_shares, vault_cubbyhole, transit_keyrings, secret_store,
		          secret_rotation_schedule_scan_cursors, secret_rotation_schedule_commands, secret_rotation_schedules, read_model_snapshots,
			          operation_approval_decisions, operation_approval_requests,
			          issuance_approval_requests, issuance_approvals,
			          access_change_requests, access_change_request_decisions, compliance_report_runs, compliance_report_schedules
			 RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := s.SystemPool().Exec(ctx, `UPDATE projection_checkpoint
		SET applied_seq=0,breakglass_issue_checked_through=NULL,
		    breakglass_authority_checked_through=NULL WHERE id=1`); err != nil {
		t.Fatalf("reset shared store projection checkpoint: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// seedTenant inserts a representative spread of tenant-scoped rows for tenantID,
// including a parent→child FK relationship (owner ← identity, owner ← certificate)
// so the offboarding's FK-ordered erase is genuinely exercised, plus a "sealed
// secret" (credentials), an SSH key, an API token, and a revocation row.
func seedTenant(t *testing.T, s *store.Store, tenantID string) {
	t.Helper()
	ctx := context.Background()
	ownerID := uuid(tenantID, 1)
	if err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`INSERT INTO owners (id, tenant_id, kind, name) VALUES ($1,$2,'Service','seed')`,
			ownerID, tenantID); err != nil {
			return err
		}
		// identity references owner (FK RESTRICT) → proves the erase deletes children first.
		if _, err := tx.Exec(ctx,
			`INSERT INTO identities (id, tenant_id, kind, name, owner_id) VALUES ($1,$2,'x509','id',$3)`,
			uuid(tenantID, 2), tenantID, ownerID); err != nil {
			return err
		}
		// certificate references owner (FK RESTRICT).
		if _, err := tx.Exec(ctx,
			`INSERT INTO certificates (id, tenant_id, owner_id, subject, fingerprint)
			 VALUES ($1,$2,$3,'CN=seed',$4)`,
			uuid(tenantID, 3), tenantID, ownerID, "fp-"+tenantID); err != nil {
			return err
		}
		// a sealed secret (the data-deletion concern).
		if _, err := tx.Exec(ctx,
			`INSERT INTO credentials (id, tenant_id, scope, ref, name, sealed)
			 VALUES ($1,$2,'issuer','ref','api_key',$3)`,
			uuid(tenantID, 4), tenantID, []byte("ciphertext")); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO secret_store (tenant_id, name, sealed)
			 VALUES ($1,'served-api-secret',$2)`,
			tenantID, []byte("served-ciphertext")); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO secret_shares (tenant_id, token_sha256, share_id, sealed, expires_at)
			 VALUES ($1,$2,'offboard-share',$3,now() + interval '1 hour')`,
			tenantID, "share-hash-"+tenantID, []byte("share-ciphertext")); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO read_model_snapshots (tenant_id, covered_seq, format_version, payload)
			 VALUES ($1,42,$2,'{}'::jsonb)`,
			tenantID, store.SnapshotFormatVersion); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO idempotency_keys (tenant_id, key, status, request_binding)
			 VALUES ($1, 'offboard-scheduler-tick', 'bound', 'offboard-scheduler-binding')`,
			tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO ssh_keys (id, tenant_id, fingerprint) VALUES ($1,$2,$3)`,
			uuid(tenantID, 5), tenantID, "ssh-"+tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO api_tokens (id, tenant_id, token_hash, subject) VALUES ($1,$2,$3,'svc')`,
			uuid(tenantID, 6), tenantID, "hash-"+tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO ca_issued_certs (tenant_id, ca_id, serial) VALUES ($1,$2,'01')`,
			tenantID, uuid(tenantID, 7)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO kubernetes_controller_posture
			        (tenant_id, controller_id, cluster_id, capability, report_id,
			         reconcile_complete, reconcile_interval_seconds, resources, reported_at)
			 VALUES ($1,$2,$3,'certificate-signing-requests',$4,true,30,'[]'::jsonb,now())`,
			tenantID, uuid(tenantID, 8), "sha256:"+strings.Repeat("a", 64), uuid(tenantID, 9)); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed tenant %s: %v", tenantID, err)
	}
	terminalTickBody := []byte(`{"ran":0,"scanned":0,"runs":[],"deferred":[],"run_limit_reached":false,"scan_limit_reached":false,"complete":true,"partial":false}`)
	if err := s.WithTenantProjection(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`INSERT INTO secret_rotation_schedule_scan_cursors (tenant_id) VALUES ($1)`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO ca_cross_sign_receipts
			        (tenant_id, ceremony_id, issuer_authority_id, target_sha256,
			         target_certificate_der, cross_certificate_der, imported, completed_at)
			 VALUES ($1,$2,$3,$4,$5,$6,false,now())`,
			tenantID, uuid(tenantID, 10), uuid(tenantID, 7),
			strings.Repeat("a", 64), []byte("target-public-der"), []byte("cross-public-der")); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO breakglass_issue_receipts
			(tenant_id,ceremony_id,request_id,subject,request_digest,bundle,event_sequence,issued_at)
			VALUES ($1,$2,'incident-1','recovery.test','digest-1','{"request_id":"incident-1"}'::jsonb,7,now())`,
			tenantID, uuid(tenantID, 11)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO breakglass_authority_receipts
			(tenant_id,ceremony_id,kind,subject,request_digest,result,event_sequence,completed_at)
			VALUES ($1,$2,'rotation','qa-successor','digest-2','{"ceremony_id":"qa"}'::jsonb,8,now())`,
			tenantID, uuid(tenantID, 12)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO secret_rotation_schedule_ticks
			        (tenant_id, idempotency_key, request_binding, due_through,
			         start_schedule_id, after_schedule_id, phase, snapshot_count, receipt,
			         owner_token, owner_generation, terminal_http_status,
			         terminal_body, created_at, updated_at, completed_at)
			 VALUES ($1, 'offboard-scheduler-tick', 'offboard-scheduler-binding', now(),
			         $2, $2, 'terminal', 0, $3::jsonb, '', 1, 200,
			         $4, now(), now(), now())`,
			tenantID, uuid(tenantID, 7), terminalTickBody, terminalTickBody)
		return err
	}); err != nil {
		t.Fatalf("seed protected scheduler authority for tenant %s: %v", tenantID, err)
	}
}

// countTenantRows returns the number of rows visible for tenantID across the
// seeded tables, read under that tenant's RLS context.
func countTenantRows(t *testing.T, s *store.Store, tenantID string) int {
	t.Helper()
	ctx := context.Background()
	total := 0
	tables := []string{"owners", "identities", "certificates", "credentials", "secret_store", "secret_shares", "secret_rotation_schedule_ticks", "secret_rotation_schedule_scan_cursors", "read_model_snapshots", "ssh_keys", "tenant_members", "api_tokens", "ca_cross_sign_receipts", "breakglass_issue_receipts", "breakglass_authority_receipts", "ca_issued_certs", "kubernetes_controller_posture"}
	if err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for _, tbl := range tables {
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&n); err != nil {
				return err
			}
			total += n
		}
		return nil
	}); err != nil {
		t.Fatalf("count tenant %s: %v", tenantID, err)
	}
	return total
}

// TestOffboardTenantErasesOnlyThatTenant is the TENANT-002 acceptance: seed two
// tenants, offboard A, and assert every seeded surface is empty for A (and the
// attestation reports a complete erase with zero residue) while B's rows are
// intact. It fails on the pre-fix tree (no OffboardTenant) and passes after.
func TestOffboardTenantErasesOnlyThatTenant(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantB, Name: "Beta"}); err != nil {
		t.Fatal(err)
	}
	seedTenant(t, s, tenantA)
	seedTenant(t, s, tenantB)
	for _, tenantID := range []string{tenantA, tenantB} {
		if err := s.WithPolicyVersionLock(ctx, tenantID, func(context.Context) error { return nil }); err != nil {
			t.Fatalf("seed tenant policy-version lock: %v", err)
		}
	}
	policyLockRows := func(tenantID string) int {
		t.Helper()
		var count int
		if err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM policy_version_tenant_locks WHERE tenant_id=$1`, tenantID).Scan(&count)
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if policyLockRows(tenantA) != 1 || policyLockRows(tenantB) != 1 {
		t.Fatal("precondition: both tenants need policy-version lock rows")
	}

	if got := countTenantRows(t, s, tenantA); got == 0 {
		t.Fatal("precondition: tenant A should have seeded rows")
	}
	bBefore := countTenantRows(t, s, tenantB)

	att, err := s.OffboardTenant(ctx, tenantA)
	if err != nil {
		t.Fatalf("OffboardTenant(A): %v", err)
	}
	if !att.Complete {
		t.Errorf("attestation not complete: %+v", att)
	}
	if att.Total == 0 {
		t.Error("attestation reports 0 rows deleted; expected the seeded rows")
	}
	if len(att.Residue) != 0 {
		t.Errorf("attestation reports residue after erase: %v", att.Residue)
	}
	if att.Deleted["policy_version_tenant_locks"] != 1 || policyLockRows(tenantA) != 0 || policyLockRows(tenantB) != 1 {
		t.Errorf("policy-version lock cleanup did not isolate the offboarded tenant: deleted=%d A=%d B=%d",
			att.Deleted["policy_version_tenant_locks"], policyLockRows(tenantA), policyLockRows(tenantB))
	}
	// Every seeded table must have a recorded delete count (the deletion proof).
	for _, tbl := range []string{"owners", "identities", "certificates", "credentials", "secret_store", "secret_shares", "secret_rotation_schedule_ticks", "secret_rotation_schedule_scan_cursors", "read_model_snapshots", "ssh_keys", "tenant_members", "api_tokens", "ca_cross_sign_receipts", "breakglass_issue_receipts", "breakglass_authority_receipts", "ca_issued_certs", "kubernetes_controller_posture", "tenants"} {
		if _, ok := att.Deleted[tbl]; !ok {
			t.Errorf("attestation missing a delete count for %s", tbl)
		}
	}

	// A's surfaces are empty (read under A's own RLS context).
	if got := countTenantRows(t, s, tenantA); got != 0 {
		t.Errorf("after offboarding, tenant A still has %d rows; want 0", got)
	}
	// A's tenant row is gone too (system view).
	if _, err := s.GetTenant(ctx, tenantA); !store.IsNotFound(err) {
		t.Errorf("tenant A's row should be gone after offboarding; GetTenant err = %v", err)
	}
	// B is untouched.
	if got := countTenantRows(t, s, tenantB); got != bBefore || got == 0 {
		t.Errorf("tenant B rows changed by A's offboarding: got %d, want %d (and >0)", got, bBefore)
	}
	if _, err := s.GetTenant(ctx, tenantB); err != nil {
		t.Errorf("tenant B's row must survive A's offboarding: %v", err)
	}
}

func TestOffboardTenantRefusesFullRestoreBeforeErasingTenant(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "restore-offboard-tenant"}); err != nil {
		t.Fatal(err)
	}
	marker := store.RestoreMarker{
		OperationID:    "11111111-1111-4111-8111-111111111801",
		ArtifactSHA256: strings.Repeat("f", 64), EventCut: 1, DeploymentID: "offboard-restore-order",
	}
	if err := s.BeginFullRestore(ctx, marker); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(),
			`DELETE FROM trstctl_recovery.restore_markers WHERE tenant_id=$1 AND operation_id=$2`,
			store.RestoreControlTenantID, marker.OperationID)
	})
	if _, err := s.OffboardTenant(ctx, tenantA); !errors.Is(err, store.ErrRestoreInProgress) {
		t.Fatalf("direct offboard under restore marker = %v, want refusal", err)
	}
	var exists bool
	if err := s.SystemPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE tenant_id=$1)`, tenantA).Scan(&exists); err != nil || !exists {
		t.Fatalf("direct offboard erased tenant behind restore marker: exists=%t err=%v", exists, err)
	}
}

func TestOffboardTenantRemovesOnlyCustomerOIDCLocators(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for _, tenantID := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantID, Name: "OIDC locator tenant"}); err != nil {
			t.Fatal(err)
		}
	}
	const authPartition = "00000000-0000-0000-0000-000000000002"
	for index, tenantID := range []string{tenantA, tenantB} {
		sessionHash := strings.Repeat("a", 64)
		if index == 1 {
			sessionHash = strings.Repeat("b", 64)
		}
		if _, err := s.SystemPool().Exec(ctx, `INSERT INTO oidc_session_locators
		    (tenant_id, browser_tenant_id, session_hash, provider_hash,
		     global_subject_hash, browser_subject_hash, id_token_iat, expires_at)
		    VALUES ($1, $2, $3, $4, $5, $6, 1700000000, now() + interval '1 hour')`,
			authPartition, tenantID, sessionHash, strings.Repeat("c", 64),
			strings.Repeat("d", 64), strings.Repeat("e", 64)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SystemPool().Exec(ctx, `INSERT INTO oidc_logout_receipts
	    (tenant_id, provider_hash, jti_hash, assertion_hash, global_subject_hash,
	     logout_iat, token_exp, completed_at, revoked_sessions)
	    VALUES ($1, $2, $3, $4, $5, 1700000000, 1700000060, now(), 1)`,
		authPartition, strings.Repeat("c", 64), strings.Repeat("f", 64),
		strings.Repeat("1", 64), strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OffboardTenant(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	for tenantID, want := range map[string]int{tenantA: 0, tenantB: 1} {
		var count int
		if err := s.SystemPool().QueryRow(ctx, `SELECT count(*) FROM oidc_session_locators
		    WHERE tenant_id = $1 AND browser_tenant_id = $2`, authPartition, tenantID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Errorf("tenant %s retained %d OIDC locators, want %d", tenantID, count, want)
		}
	}
	var receipts int
	if err := s.SystemPool().QueryRow(ctx, `SELECT count(*) FROM oidc_logout_receipts
	    WHERE tenant_id = $1`, authPartition).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if receipts != 1 {
		t.Fatalf("customer offboard removed shared logout cutoff: receipts=%d", receipts)
	}
}

func TestOffboardTenantErasesOnlyItsApplicationSecretActorFence(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "actor-fence-tenant"}); err != nil {
			t.Fatal(err)
		}
	}
	actorA := &events.Actor{Subject: "offboard-alice", Roles: []string{"operator"}}
	actorB := &events.Actor{Subject: "neighbor-bob", Roles: []string{"auditor", "operator"}}
	for index, fixture := range []struct {
		tenant string
		actor  *events.Actor
	}{
		{tenant: tenantA, actor: actorA},
		{tenant: tenantB, actor: actorB},
	} {
		if _, err := s.ClaimApplicationSecretMutationFence(ctx, store.ApplicationSecretMutationFence{
			TenantID: fixture.tenant, Name: "offboard/pending", Operation: "create",
			EventID:        fmt.Sprintf("77960000-0000-4000-8000-%012d", index+1),
			EventType:      projections.EventApplicationSecretCreated,
			SchemaVersion:  projections.ApplicationSecretMutationSchemaVersion,
			RequestBinding: strings.Repeat(fmt.Sprintf("%x", index+1), 64),
			Payload:        []byte(`{"action":"create"}`), Actor: fixture.actor,
		}); err != nil {
			t.Fatalf("claim tenant %s actor fence: %v", fixture.tenant, err)
		}
	}
	if _, err := s.OffboardTenant(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetApplicationSecretMutationFence(ctx, tenantA, "offboard/pending"); !store.IsNotFound(err) {
		t.Fatalf("offboarded tenant actor fence survived: %v", err)
	}
	neighbor, err := s.GetApplicationSecretMutationFence(ctx, tenantB, "offboard/pending")
	if err != nil || !reflect.DeepEqual(neighbor.Actor, actorB) ||
		neighbor.ActorSubjectRef != privacy.SubjectRef(tenantB, actorB.Subject) {
		t.Fatalf("neighbor tenant actor fence changed: %+v err=%v", neighbor, err)
	}
}

// TestOffboardTenantRejectsEmptyTenant: an empty tenant id is rejected (fail
// closed) — under RLS it would match nothing and silently "succeed", which for a
// deletion path is the fail-open we refuse.
func TestOffboardTenantRejectsEmptyTenant(t *testing.T) {
	s := newStore(t)
	if _, err := s.OffboardTenant(context.Background(), ""); err == nil {
		t.Error("OffboardTenant(\"\") must fail closed, not silently no-op")
	}
}

// TestOffboardTenantIsIdempotent: offboarding an already-erased tenant is a safe
// no-op (every count 0, still Complete), so replaying the tenant.offboarded event
// on a rebuild does not error.
func TestOffboardTenantIsIdempotent(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	seedTenant(t, s, tenantA)
	if _, err := s.OffboardTenant(ctx, tenantA); err != nil {
		t.Fatalf("first offboard: %v", err)
	}
	att, err := s.OffboardTenant(ctx, tenantA)
	if err != nil {
		t.Fatalf("second offboard (should be a no-op): %v", err)
	}
	if !att.Complete || att.Total != 0 {
		t.Errorf("re-offboard should delete 0 rows and be complete; got %+v", att)
	}
}

func TestOffboardTenantErasesMetadataWithoutRegistration(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	// Isolated SQL residue fixture, not a customer lifecycle: an absent tenant
	// row is not proof that all its other tables are empty. No early return is
	// allowed, even when certificates itself is empty. The tenants are fresh:
	// the package's shared tenantA carries other tests' rows (24 MDM SCEP
	// policies and 3 target revisions in a CI test slice), which the exact
	// erasure count below must not include.
	tenantA, tenantB := googleuuid.NewString(), googleuuid.NewString()
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO certificate_metadata_watermarks
				(tenant_id,latest_sequence,unknown_write) VALUES($1,7,false)`, tenant); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO certificate_metadata_receipts
				(tenant_id,event_sequence,event_id,event_digest) VALUES($1,7,'isolated-residue',$2)`, tenant, strings.Repeat("a", 64))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	countMetadata := func(tenant string) int {
		t.Helper()
		var count int
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM certificate_metadata_watermarks WHERE tenant_id=$1) +
				(SELECT count(*) FROM certificate_metadata_receipts WHERE tenant_id=$1)`, tenant).Scan(&count)
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := countMetadata(tenantB)
	att, err := s.OffboardTenant(ctx, tenantA)
	if err != nil || !att.Complete || att.Total != 2 || att.Deleted["certificates"] != 0 ||
		att.Deleted["certificate_metadata_watermarks"] != 1 || att.Deleted["certificate_metadata_receipts"] != 1 {
		t.Fatalf("erase orphan metadata: %+v, %v", att, err)
	}
	if got := countMetadata(tenantA); got != 0 {
		t.Fatalf("orphan rows survived: %d", got)
	}
	if got := countMetadata(tenantB); got != before || got != 2 {
		t.Fatalf("neighbor metadata changed: %d, before %d", got, before)
	}
	att, err = s.OffboardTenant(ctx, tenantA)
	if err != nil || !att.Complete || att.Total != 0 {
		t.Fatalf("repeat orphan erase: %+v, %v", att, err)
	}
	// Also exercise the nonempty certificate branch with no registration row.
	// These are isolated recovery residues, not fabricated served lifecycle data.
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO owners (id,tenant_id,kind,name)
			VALUES($1,$2,'Service','orphan fixture')`, uuid(tenantA, 1), tenantA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO certificates (id,tenant_id,owner_id,subject,fingerprint)
			VALUES($1,$2,$3,'CN=orphan','orphan-fixture')`, uuid(tenantA, 3), tenantA, uuid(tenantA, 1))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	att, err = s.OffboardTenant(ctx, tenantA)
	if err != nil || !att.Complete || att.Total != 3 || att.Deleted["certificates"] != 1 ||
		att.Deleted["certificate_metadata_watermarks"] != 1 || att.Deleted["owners"] != 1 {
		t.Fatalf("erase orphan certificate and dependencies: %+v, %v", att, err)
	}
	if got := countMetadata(tenantB); got != before {
		t.Fatalf("orphan certificate erase changed neighbor metadata: %d, before %d", got, before)
	}
}

func TestOffboardTenantLocksLifecycleThenMetadataBeforeDependencies(t *testing.T) {
	for _, held := range []string{"lifecycle", "metadata"} {
		t.Run(held, func(t *testing.T) {
			s := newStore(t)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "lock-order"}); err != nil {
				t.Fatal(err)
			}
			const runID = "33333333-3333-4333-8333-333333333333"
			if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO privacy_retention_runs (tenant_id,run_id,enforced_at)
					VALUES($1,$2,now())`, tenantA, runID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			started := false
			err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				if held == "lifecycle" {
					if _, err := s.LockLiveTenantRegistrationSnapshotTx(ctx, tx, tenantA); err != nil {
						return err
					}
				} else if err := s.LockCertificateMetadataOrderTx(ctx, tx, tenantA); err != nil {
					return err
				}
				var blocker int
				if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
					return err
				}
				started = true
				go func() {
					_, err := s.OffboardTenant(ctx, tenantA)
					result <- err
				}()
				// Observe a real waiter on this backend's advisory grant. Timing
				// alone would not prove that offboard reached the competing lock.
				for {
					var waiting bool
					if err := tx.QueryRow(ctx, `SELECT EXISTS (
						SELECT 1 FROM pg_locks l WHERE l.locktype='advisory' AND NOT l.granted
						AND $1::int=ANY(pg_blocking_pids(l.pid))
					)`, blocker).Scan(&waiting); err != nil {
						return err
					}
					if waiting {
						break
					}
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(5 * time.Millisecond):
					}
				}
				if held == "lifecycle" {
					// Mirrors revocation's real order. Offboard must not hold
					// metadata while waiting for our shared lifecycle grant.
					return s.LockCertificateMetadataOrderTx(ctx, tx, tenantA)
				}
				var id string
				// Offboard waiting on metadata must not already own a dependent
				// retention row, which the metadata projector writes before
				// certificates and the offboard catalog deletes before them too.
				return tx.QueryRow(ctx, `SELECT run_id::text FROM privacy_retention_runs
					WHERE tenant_id=$1 AND run_id=$2 FOR UPDATE NOWAIT`, tenantA, runID).Scan(&id)
			})
			if started {
				if peerErr := <-result; peerErr != nil {
					t.Errorf("competing offboard: %v", peerErr)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEveryTenantTableCoveredByOffboard(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()

	rows, err := s.SystemPool().Query(ctx, `
		SELECT c.relname
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public'
		  AND c.relkind = 'r'
		  AND EXISTS (
		      SELECT 1 FROM pg_attribute a
		      WHERE a.attrelid = c.oid
		        AND a.attname = 'tenant_id'
		        AND a.attnum > 0
		        AND NOT a.attisdropped
		  )
		ORDER BY c.relname`)
	if err != nil {
		t.Fatalf("query tenant tables: %v", err)
	}
	defer rows.Close()

	var tenantTables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatalf("scan tenant table: %v", err)
		}
		tenantTables = append(tenantTables, table)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("tenant table rows: %v", err)
	}

	covered := make(map[string]bool, len(store.TenantScopedTables))
	for _, table := range store.TenantScopedTables {
		covered[table] = true
	}

	var missing []string
	for _, table := range tenantTables {
		if !covered[table] {
			missing = append(missing, table)
		}
	}
	sort.Strings(missing)
	if len(missing) != 0 {
		t.Fatalf("tenant-scoped tables missing from OffboardTenant catalog: %v", missing)
	}

	actual := make(map[string]bool, len(tenantTables))
	for _, table := range tenantTables {
		actual[table] = true
	}
	var stale []string
	for _, table := range store.TenantScopedTables {
		if !actual[table] {
			stale = append(stale, table)
		}
	}
	sort.Strings(stale)
	if len(stale) != 0 {
		t.Fatalf("OffboardTenant catalog names tables without tenant_id in the live schema: %v", stale)
	}
}

// uuid builds a deterministic uuid for a tenant + a small ordinal, so seeded rows
// have stable, distinct primary keys without importing a uuid library.
func uuid(tenantID string, n int) string {
	// tenantID is "11111111-1111-1111-1111-111111111111" form; swap the last block
	// for a per-row suffix so the ids are valid and unique within the tenant.
	return tenantID[:24] + fmt.Sprintf("%012d", n)
}

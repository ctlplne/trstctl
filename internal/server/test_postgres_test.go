// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/storetest"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"
)

var sourceTreeSignerAuthSecret = filepath.Join("data", "signer", "sign-auth.bin")

// seedApplicationSecretFixture is a test-only direct database fixture. Production
// code intentionally exposes no Store mutator that can bypass the authoritative
// application-secret event projector.
func seedApplicationSecretFixture(
	t *testing.T,
	s *store.Store,
	tenantID, name string,
	sealed []byte,
) store.Secret {
	t.Helper()
	ctx := context.Background()
	var out store.Secret
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO secret_store (tenant_id, name, sealed, version)
			VALUES ($1, $2, $3, 1)
			RETURNING id::text, tenant_id::text, name, version, created_at, updated_at`,
			tenantID, name, sealed).Scan(
			&out.ID, &out.TenantID, &out.Name, &out.Version, &out.CreatedAt, &out.UpdatedAt); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO secret_store_versions (tenant_id, name, version, sealed, written_at)
			VALUES ($1, $2, 1, $3, $4)`, tenantID, name, sealed, out.UpdatedAt)
		return err
	})
	if err != nil {
		t.Fatalf("seed application-secret fixture %s: %v", name, err)
	}
	out.Sealed = append([]byte(nil), sealed...)
	return out
}

func assertNoSourceTreeSignerAuthSecret(t *testing.T, phase string) {
	t.Helper()
	if _, err := os.Stat(sourceTreeSignerAuthSecret); err == nil {
		t.Fatalf("%s wrote signer authentication material into the source tree: %s", phase, sourceTreeSignerAuthSecret)
	} else if !os.IsNotExist(err) {
		t.Fatalf("inspect source-tree signer authentication path after %s: %v", phase, err)
	}
}

var serverTestPG struct {
	once     sync.Once
	dsn      string
	binaries string
	stop     func() error
	dir      string
	err      error
}

var serverTestProviderPG struct {
	once sync.Once
	dsn  string
	db   *embeddedpostgres.EmbeddedPostgres
	dir  string
	err  error
}

// serverTestProviderPostgresDSN is a local TCP target for database credential
// providers. The control plane's bundled database uses a private peer socket;
// it cannot serve as a provider target or a network-login verification target.
func serverTestProviderPostgresDSN(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("starts a local PostgreSQL provider target; skipped in -short")
	}
	serverTestProviderPG.once.Do(func() {
		dir, err := os.MkdirTemp("", "trstctl-provider-pg-")
		if err != nil {
			serverTestProviderPG.err = err
			return
		}
		serverTestProviderPG.dir = dir
		for _, name := range []string{"bin", "runtime", "data"} {
			if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
				serverTestProviderPG.err = err
				return
			}
		}
		port := freeTCPPort(t)
		password := uuid.NewString()
		db := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
			Version(embeddedpostgres.V16).
			Username("postgres").Password(password).Database("postgres").
			Port(uint32(port)).ConnectionHost("127.0.0.1"). // #nosec G115 -- test port is bounded by TCP listener
			RuntimePath(filepath.Join(dir, "runtime")).DataPath(filepath.Join(dir, "data")).
			BinariesPath(filepath.Join(dir, "bin")).
			StartParameters(map[string]string{"listen_addresses": "127.0.0.1"}).
			Logger(io.Discard).StartTimeout(90 * time.Second))
		if err := db.Start(); err != nil {
			serverTestProviderPG.err = err
			return
		}
		serverTestProviderPG.db = db
		serverTestProviderPG.dsn = fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%d/postgres?sslmode=disable", password, port)
	})
	if serverTestProviderPG.err != nil {
		t.Fatalf("local PostgreSQL provider target: %v", serverTestProviderPG.err)
	}
	return serverTestProviderPG.dsn
}

func TestServerTestProviderPostgresUsesAuthenticatedTCP(t *testing.T) {
	dsn := serverTestProviderPostgresDSN(t)
	profile, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Host != "127.0.0.1" || profile.Port == 0 || profile.Password == "" {
		t.Fatal("provider target does not have a loopback TCP address and password")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, profile)
	if err != nil {
		t.Fatal("provider target refused its configured login")
	}
	var one int
	if err := conn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatal("provider target did not answer a query over TCP")
	}
	_ = conn.Close(context.Background())
	profile.Password = uuid.NewString()
	if unexpected, err := pgx.ConnectConfig(ctx, profile); err == nil {
		_ = unexpected.Close(context.Background())
		t.Fatal("provider target accepted a different password")
	}
}

func TestMain(m *testing.M) {
	// The shard runner owns the wall clock. Emit aggregated Go stack frames
	// before its cutoff so a stalled test leaves evidence in its NDJSON.
	// Profile level 1 reports code locations without function arguments.
	if stamp, err := strconv.ParseInt(os.Getenv("TRSTCTL_TEST_SHARD_STACK_AT_MS"), 10, 64); err == nil {
		time.AfterFunc(time.Until(time.UnixMilli(stamp)), func() {
			fmt.Fprintln(os.Stderr, "TRSTCTL_SERVER_SHARD_STACKS")
			_ = pprof.Lookup("goroutine").WriteTo(os.Stderr, 1)
		})
	}
	code := 1
	if _, err := os.Stat(sourceTreeSignerAuthSecret); os.IsNotExist(err) {
		code = m.Run()
	} else if err == nil {
		fmt.Fprintf(os.Stderr, "server tests refuse source-tree signer authentication material: %s\n", sourceTreeSignerAuthSecret)
	} else {
		fmt.Fprintf(os.Stderr, "server tests could not inspect source-tree signer authentication path %s: %v\n", sourceTreeSignerAuthSecret, err)
	}
	if serverTestPG.stop != nil {
		_ = serverTestPG.stop()
	}
	if serverTestProviderPG.db != nil {
		_ = serverTestProviderPG.db.Stop()
	}
	if serverTestProviderPG.dir != "" {
		_ = os.RemoveAll(serverTestProviderPG.dir)
	}
	if serverTestPG.dir != "" {
		_ = os.RemoveAll(serverTestPG.dir)
	}
	if _, err := os.Stat(sourceTreeSignerAuthSecret); err == nil {
		fmt.Fprintf(os.Stderr, "server tests wrote signer authentication material into the source tree: %s\n", sourceTreeSignerAuthSecret)
		code = 1
	} else if !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "server tests could not inspect source-tree signer authentication path %s: %v\n", sourceTreeSignerAuthSecret, err)
		code = 1
	}
	os.Exit(code)
}

func serverTestPostgresDSN(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	dsn, _ := serverTestPostgres(t)
	return dsn
}

func serverTestTargetPostgresBinaries(t *testing.T, targetDir string) string {
	t.Helper()
	// Independent TCP target tests can also run on platforms without a bundled
	// control plane. On those systems the target owns its original installation.
	if !bundledPGSupportedPlatform() {
		return filepath.Join(targetDir, "bin")
	}
	_, binaries := serverTestPostgres(t)
	return binaries
}

// Each test process owns one verified PostgreSQL installation. Target fixtures
// can use its executables while creating separate clusters, credentials and
// listeners. The bundled server owns the executables until TestMain stops it.
func serverTestPostgres(t *testing.T) (dsn, binaries string) {
	t.Helper()
	serverTestPG.once.Do(func() {
		dir, err := os.MkdirTemp(serverTestPostgresTempRoot(), "trstctl-server-pg")
		if err != nil {
			serverTestPG.err = err
			return
		}
		serverTestPG.dir = dir
		started := time.Now()
		dsn, binaries, stop, err := startBundledPostgresWith(config.Postgres{
			Mode:    config.PostgresBundled,
			DataDir: dir,
			Port:    freeTCPPort(t),
		}, map[string]string{"fsync": "off", "full_page_writes": "off"}) // the data lives as long as this test run
		if err != nil {
			_ = os.RemoveAll(dir)
			serverTestPG.dir = ""
			serverTestPG.err = fmt.Errorf("shared embedded postgres start after %s: %w", time.Since(started).Round(time.Millisecond), err)
			return
		}
		serverTestPG.dsn = dsn
		serverTestPG.binaries = binaries
		serverTestPG.stop = stop
	})
	if serverTestPG.err != nil {
		t.Fatalf("server test postgres: %v", serverTestPG.err)
	}
	return serverTestPG.dsn, serverTestPG.binaries
}

// serverTestPostgresTempRoot separates database state from the host-visible DoD
// receipt mount. Docker Desktop may map files in that bind mount to root even
// though the proof runner is non-root; PostgreSQL correctly rejects that owner
// mismatch. The runner's /tmp is a private, non-executable tmpfs.
// Linux CI puts only the shared fixture's data on tmpfs. A TRUNCATE can
// otherwise spend the entire reset deadline syncing new relation files.
// MkdirTemp gives each worker its own directory. The verified executables,
// socket, and other tests' clusters keep their usual locations.
func serverTestPostgresTempRoot() string {
	if os.Getenv("TRSTCTL_DOD_RUNTIME_TEMP_ROOT") == "/dod-tmp" {
		return "/tmp"
	}
	return os.Getenv("TRSTCTL_SERVER_TEST_PG_ROOT")
}

func TestServerTestPostgresUsesContainerOwnedScratchInDODRunner(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TRSTCTL_SERVER_TEST_PG_ROOT", root)
	t.Setenv("TRSTCTL_DOD_RUNTIME_TEMP_ROOT", "/dod-tmp")
	if got := serverTestPostgresTempRoot(); got != "/tmp" {
		t.Fatalf("DoD Postgres temp root = %q, want container-owned /tmp", got)
	}
	t.Setenv("TRSTCTL_DOD_RUNTIME_TEMP_ROOT", "")
	if got := serverTestPostgresTempRoot(); got != root {
		t.Fatalf("server slice Postgres temp root = %q, want %q", got, root)
	}
	t.Setenv("TRSTCTL_SERVER_TEST_PG_ROOT", "")
	if got := serverTestPostgresTempRoot(); got != "" {
		t.Fatalf("ordinary test Postgres temp root = %q, want Go default", got)
	}
}

func newServerTestStore(t *testing.T, options ...store.OpenOption) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, serverTestPostgresDSN(t), options...)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	resetServerTestStore(t, st)
	return st
}

func TestServerTestResetClearsOnlyPriorSCEPFixtures(t *testing.T) {
	st := newServerTestStore(t)
	nonce := "fixture-replay-check"
	expires := time.Now().UTC().Add(time.Minute)
	claim := func(want bool) {
		t.Helper()
		claimed, err := st.ConsumeMDMSCEPNonce(t.Context(), servedTestTenant, nonce, expires)
		if err != nil || claimed != want {
			t.Fatalf("SCEP fixture claim=%v want %v err=%v", claimed, want, err)
		}
	}
	// Two requests in one installation must still reject the replay.
	claim(true)
	claim(false)
	// A new test represents an independent installation.
	resetServerTestStore(t, st)
	claim(true)
	claim(false)
}

func TestServerTestResetClearsProfileEditApprovals(t *testing.T) {
	st := newServerTestStore(t)
	now := time.Now().UTC()
	err := st.WithTenant(t.Context(), servedTestTenant, func(tx pgx.Tx) error {
		return st.ApplyProfileEditApprovalRequestedTx(t.Context(), tx, store.ProfileEditApproval{
			TenantID: servedTestTenant, ID: uuid.NewString(), Name: "fixture", Requester: "fixture-writer",
			RequiredApprovals: 1, ExpectedActiveVersion: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	rows, err := st.ListProfileEditApprovals(t.Context(), servedTestTenant)
	if err != nil || len(rows) != 0 {
		t.Fatalf("profile approval rows after fixture reset = %d, error %v", len(rows), err)
	}
}

func TestServerTestResetClearsPAMSessionApprovalLinks(t *testing.T) {
	st := newServerTestStore(t)
	ctx := context.Background()
	session := uuid.NewString()
	recordApproval := func() error {
		return st.WithTenant(ctx, servedTestTenant, func(tx pgx.Tx) error {
			return st.ApplyPAMSessionApprovalLinkTx(ctx, tx, servedTestTenant, session, uuid.NewString(), time.Now().UTC())
		})
	}
	if err := recordApproval(); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	// The same scenario uses the same deterministic session ID, but its new
	// pair of reviewers approves a distinct request in the new fixture.
	if err := recordApproval(); err != nil {
		t.Fatalf("approval link survived fixture reset: %v", err)
	}
}

func TestServerTestResetClearsPAMSSHActivation(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	session, request := uuid.NewString(), uuid.NewString()
	if err := st.WithTenant(ctx, servedTestTenant, func(tx pgx.Tx) error {
		return st.ApplyPAMSSHActivationRequestedTx(ctx, tx, servedTestTenant, session, request, time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	if activation, err := st.GetPAMSSHActivation(ctx, servedTestTenant, session); err != nil || activation.RequestID != request {
		t.Fatalf("SSH activation missing before fixture reset: %v", err)
	}
	resetServerTestStore(t, st)
	if _, err := st.GetPAMSSHActivation(ctx, servedTestTenant, session); !store.IsNotFound(err) {
		t.Fatalf("SSH activation survived fixture reset: %v", err)
	}
}

func TestCR016ServerTestResetClearsCertificateBindings(t *testing.T) {
	st := newServerTestStore(t)
	ctx := context.Background()
	agentID := uuid.NewString()
	_, err := st.SystemPool().Exec(ctx, `INSERT INTO agent_certificate_bindings
        (tenant_id, agent_id, serial, fingerprint, not_after, event_seq)
        VALUES ($1,$2,$3,$4,now() + interval '1 hour',1)`, servedTestTenant, agentID, "fixture-serial", "fixture-fingerprint")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.SystemPool().Exec(context.Background(), `DELETE FROM agent_certificate_bindings WHERE tenant_id=$1 AND agent_id=$2`, servedTestTenant, agentID)
	})
	resetServerTestStore(t, st)
	var count int
	if err := st.SystemPool().QueryRow(ctx, `SELECT count(*) FROM agent_certificate_bindings WHERE tenant_id=$1 AND agent_id=$2`, servedTestTenant, agentID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("reset retained %d live certificate bindings from the previous served test", count)
	}
}

func TestServerTestResetClearsSwitchingImports(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	id := uuid.NewString()
	err := st.WithTenant(ctx, servedTestTenant, func(tx pgx.Tx) error {
		imp := store.SwitchingImport{
			ID: id, Name: "fixture import", Format: "csv", PreviewDigest: "fixture",
			RowsTotal: 1, Counts: map[string]int{"unparseable": 1}, GapCounts: map[string]int{},
			CreatedBy: "fixture-writer", CreatedAt: time.Now().UTC(),
		}
		if err := st.ApplySwitchingImportStartedTx(ctx, tx, servedTestTenant, imp, 1); err != nil {
			return err
		}
		return st.ApplySwitchingImportRowsRecordedTx(ctx, tx, servedTestTenant, id, []store.SwitchingImportRow{{Row: 1, Outcome: "unparseable"}}, 2)
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		imports, err := st.ListSwitchingImports(ctx, servedTestTenant, 10)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := st.ListSwitchingImportRows(ctx, servedTestTenant, id, "", "", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(imports) != want || len(rows) != want {
			t.Fatalf("fixture imports=%d rows=%d, want %d of each", len(imports), len(rows), want)
		}
	}
	check(1)
	resetServerTestStore(t, st)
	check(0)
}

func TestServerTestResetClearsSecretProjects(t *testing.T) {
	st := newServerTestStore(t)
	ctx := context.Background()
	if _, err := st.SystemPool().Exec(ctx, `INSERT INTO secret_projects
		(tenant_id, slug, created_at, event_sequence) VALUES ($1, 'project-fixture', now(), 1)`, servedTestTenant); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	var count int
	if err := st.SystemPool().QueryRow(ctx, `SELECT count(*) FROM secret_projects WHERE tenant_id=$1`, servedTestTenant).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("reset retained %d secret projects", count)
	}
}

func TestServerTestResetClearsExternalObservers(t *testing.T) {
	st := newServerTestStore(t)
	ctx := context.Background()
	observerID := uuid.NewString()
	if _, err := st.SystemPool().Exec(ctx, `INSERT INTO external_observers
		(tenant_id, id, name, events_url, enabled, created_at, updated_at, event_sequence)
		VALUES ($1, $2, 'prior-test-observer', 'https://observer.example.test/events', true, now(), now(), 1)`,
		servedTestTenant, observerID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.SystemPool().Exec(context.Background(),
			`DELETE FROM external_observers WHERE tenant_id=$1 AND id=$2`, servedTestTenant, observerID)
	})
	resetServerTestStore(t, st)
	var count int
	if err := st.SystemPool().QueryRow(ctx,
		`SELECT count(*) FROM external_observers WHERE tenant_id=$1 AND id=$2`,
		servedTestTenant, observerID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("reset retained %d external observers from the previous served test", count)
	}
}

func TestServerTestResetClearsApplicationSecretRewrapGate(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: servedTestTenant, Name: "rewrap-reset-fixture", EventSeq: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SystemPool().Exec(ctx, `INSERT INTO application_secret_rewrap_gates
		(tenant_id, tenant_epoch, operation_id, operation_kind, rewrap_in_progress, v2_required)
		SELECT tenant_id, epoch_id, $2, 'deployment', true, true
		FROM application_secret_tenant_epochs WHERE tenant_id=$1`, servedTestTenant, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	var count int
	if err := st.SystemPool().QueryRow(ctx,
		`SELECT count(*) FROM application_secret_rewrap_gates WHERE tenant_id=$1`, servedTestTenant).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("reset retained %d application-secret rewrap gates", count)
	}
}

func newServerRewrapStore(t *testing.T) *store.Store {
	t.Helper()
	return storetest.OpenRewrapCutoverStore(t, newServerTestStore(t), serverTestPostgresDSN(t))
}

// The key-domain tests assemble the production server. Its HTTPS identity and
// browser session signing key must belong to the same disposable installation.
func keyDomainTestConfig(root string) *config.Config {
	cfg := config.Default()
	cfg.RateLimit.Enabled = false
	cfg.Audit.SigningKeyFile = filepath.Join(root, "audit-signing-key.pem")
	cfg.Secrets.KEKFile = filepath.Join(root, "deployment-kek")
	cfg.Auth.SessionSecretFile = filepath.Join(root, "session.secret")
	cfg.Server.TLS.InternalStateFile = filepath.Join(root, "internal-server.pem")
	cfg.Server.TLS.InternalTrustFile = filepath.Join(root, "internal-server.crt")
	return cfg
}

func resetServerTestStore(t *testing.T, st *store.Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const roots = `trstctl_recovery.event_ingress_journal,
		          trstctl_recovery.restore_activity_tokens, trstctl_recovery.restore_markers, trstctl_recovery.restore_notices,
		          installation_identity, tenants, projection_tenant_quarantines, projection_applied_event_receipts, browser_sessions, idempotency_keys, outbox, external_observers, external_observations, rate_limits, deployment_kek_domain,
		          windows_local_account_scans, windows_local_account_rotations,
		          slack_installs, slack_user_links, slack_approval_messages, slack_one_time_codes,
		          access_bundles, access_bundle_runs, access_bundle_activity,
		          owners, issuers, identities, identity_transitions, deployment_target_revisions, deployment_targets,
		          application_catalog_reviews, cbom_tls_coverage,
		          agents, agent_certificate_bindings, agent_cert_revocations, agent_role_grants, kmip_clients, agent_removal_commands, agent_bootstrap_tokens, kubernetes_controller_posture, kubernetes_cluster_controllers, ssh_trust_fleet_hosts, ssh_trust_fleet_rollouts, kubernetes_trust_rollout_clusters, kubernetes_trust_rollouts, audit_anchors, tsa_certificates, policy_bindings, tenant_members, attestations, api_tokens, api_token_revocation_commands, oidc_session_locators, oidc_logout_receipts, oidc_prelogin_states, certificates, acme_upstream_ari, certificate_metadata_watermarks, certificate_metadata_receipts,
		          identity_terminal_commands, identity_terminal_receipts,
		          migration_runs, switching_imports, ca_authorities, ca_key_ceremonies, ca_ceremony_approvals, ca_ceremony_cancel_commands, ca_ceremony_effect_commands,
		          certificate_revocation_authority_commands, certificate_revocation_authority_fences,
		          ca_issued_certs, ca_crls, ca_crl_parts, ca_ocsp_responders, ssh_keys, ct_watched_domains, ct_log_checkpoints,
		          crypto_assets, credentials, audit_checkpoints, certificate_profiles, profile_edit_approvals,
		          secret_sync_workload_identity_sources, workload_attester_trust_sources, workload_attester_trust_commands, workload_attester_trust_receipts,
		          discovery_segments, discovery_sources, discovery_schedules, discovery_runs, discovery_findings,
		          revocation_endpoint_health, tenant_control_plane_keygen, tenant_acme_caa_policy, tenant_single_operator, install_state, setup_secrets, local_credentials, local_signin_attempts, tenant_provider_permissions,
		          tenant_member_upsert_commands, tenant_member_offboard_commands, tenant_custom_roles,
		          tenant_setup_preferences, tenant_local_signin_policy, webauthn_challenges, local_passkey_accounts, local_passkeys, local_passkey_revocations,
		          notification_channels, notification_reads, notification_responses, expiry_interim_responders, notification_threshold_deliveries, notification_test_operations,
		          notification_delivery_receipts, notification_routing_policies,
		          endpoint_verifications, connector_delivery_receipts, lifecycle_rotation_runs, remediation_playbook_runs,
		          outbox_reconciliation_conflicts, incident_executions, incident_fleet_reissuance_runs,
		          pam_sessions, pam_session_approval_links, pam_ssh_activations, pam_targets, pam_gateway_pools, pam_recording_uploads, pam_session_recording_chunks, pam_session_recordings, machine_sessions, nhi_access_review_campaigns, nhi_access_review_items,
		          access_change_requests, access_change_request_decisions, compliance_report_schedules,
		          privacy_subject_erasure_preparations, privacy_subject_erasure_operations,
		          privacy_subject_erasures, privacy_retention_runs, privacy_archive_erasure_attestations,
		          transit_keyrings, transit_key_facts, tenant_key_domains,
		          secret_projects, secret_project_environments, secret_project_members,
		          secret_shares, vault_cubbyhole, secret_store, secret_deliveries, secret_rotation_schedule_ticks, secret_rotation_schedule_scan_cursors, secret_rotation_schedule_commands, secret_static_rotation_commands, secret_rotation_schedules, approved_target_event_fences, application_secret_mutation_fences, application_secret_tenant_epochs, application_secret_mutation_receipts, application_secret_rewrap_gates,
		          dynamic_secret_operations, dynamic_secret_leases, dynamic_secret_lease_access, secret_sync_jobs, read_model_snapshots,
		          managed_key_operations, managed_keys, code_signing_operations,
		          operation_approval_decisions, operation_approval_requests,
		          issuance_approval_requests, issuance_approvals,
		          agent_job_credential_redemptions, agent_job_receipts, agent_job_attempt_bindings, agent_job_operator_releases, agent_job_appliance_references, adcs_template_posture, adcs_enrollment_service_posture,
		          cmdb_reconcile_schedules, cmdb_ci_inventory, owner_ownership_conflicts,
		          ticket_intake_schedules, issuance_requests,
		          enrollment_diagnostic_observations, enrollment_diagnostics,
		          acme_dns01_provider_configs,
		          audit_feed_deliveries, audit_feed_destinations,
		          mdm_scep_policies, mdm_scep_nonce_fences, mdm_poll_schedules, mdm_device_correlations, agent_upgrade_campaigns,
		          provider_breakglass_grants, provider_tenants, provider_operator_delegations, provider_suspend_commands,
		          provider_tenant_quotas, provider_usage_coverage, provider_usage_meters, provider_billing_companies,
		          provider_billing_sync_pushes, provider_psa_tickets, provider_rmm_devices, provider_doc_records,
		          ssh_certificate_revocations, listener_session_observations`
	var observe func() string
	start := time.Now()
	step := "begin transaction"
	err := pgx.BeginFunc(ctx, st.SystemPool(), func(tx pgx.Tx) error {
		observe = watchFixtureReset(ctx, st.SystemPool(), tx.Conn().PgConn().PID(), 5*time.Second)
		step = "reset tables"
		if err := resetFixtureRelations(ctx, tx, roots, true); err != nil {
			return err
		}
		step = "commit transaction"
		return nil
	})
	if observe != nil {
		if sample := observe(); sample != "" {
			t.Logf("slow shared server postgres reset after %v: %s", time.Since(start).Round(time.Millisecond), sample)
		}
	}
	if err != nil {
		t.Fatalf("reset shared server postgres (%s) after %v: %v", step, time.Since(start).Round(time.Millisecond), err)
	}
	if _, err := st.SystemPool().Exec(ctx,
		`UPDATE projection_checkpoint
		    SET applied_seq = 0, failed_seq = NULL, last_error = NULL,
		        failed_at = NULL, breakglass_issue_checked_through = NULL,
		        breakglass_authority_checked_through = NULL,
		        legacy_managed_ca_inventory_checked_through = 0,
		        external_issuer_checked_through = 0,
		        key_origin_derivation_checked_through = 0,
		        ca_reprotection_name_checked_through = NULL, updated_at = now()
		  WHERE id = 1`); err != nil {
		t.Fatalf("reset projection checkpoint: %v", err)
	}
	if _, err := st.SystemPool().Exec(ctx, `UPDATE outbox_reconciliation_checkpoint SET reconciled_seq = 0, updated_at = now() WHERE id = 1`); err != nil {
		t.Fatalf("reset outbox reconciliation checkpoint: %v", err)
	}
}

func TestServerFixtureResetsProjectionRecoveryCursors(t *testing.T) {
	st := newServerTestStore(t)
	if _, err := st.SystemPool().Exec(t.Context(),
		`UPDATE projection_checkpoint SET ca_reprotection_name_checked_through = 9,
		 legacy_managed_ca_inventory_checked_through = 9,
		 external_issuer_checked_through = 9,
		 key_origin_derivation_checked_through = 9 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	var checkedThrough *int64
	var legacyManagedCA, externalIssuer, keyOrigin int64
	if err := st.SystemPool().QueryRow(t.Context(),
		`SELECT ca_reprotection_name_checked_through,
		 legacy_managed_ca_inventory_checked_through,
		 external_issuer_checked_through,
		 key_origin_derivation_checked_through
		 FROM projection_checkpoint WHERE id = 1`).
		Scan(&checkedThrough, &legacyManagedCA, &externalIssuer, &keyOrigin); err != nil {
		t.Fatal(err)
	}
	if checkedThrough != nil || legacyManagedCA != 0 || externalIssuer != 0 || keyOrigin != 0 {
		t.Fatalf("fresh event stream retained projection recovery cursors: ca=%v managed_ca=%d external_issuer=%d key_origin=%d",
			checkedThrough, legacyManagedCA, externalIssuer, keyOrigin)
	}
}

// CR-045: each served integration starts with no prior target-local ingress
// attempt, including a failed attempt left by another test on the shared PG.
func TestServerFixtureResetsEventIngressJournalCR045(t *testing.T) {
	st := newServerTestStore(t)
	const tenant = "49900000-0000-4000-8000-0000000000d1"
	const operation = "49900000-0000-4000-8000-0000000000d2"
	if _, err := st.SystemPool().Exec(t.Context(), `INSERT INTO trstctl_recovery.event_ingress_journal
		(tenant_id,operation_id,event_id,event_type,producer_tenant_scope,producer_key_id,producer_mac,explicit_time)
		VALUES ($1,$2,'plain-reset-event','tenant.registered',$3,'plain-v1',repeat('a',32)::bytea,false)`,
		tenant, operation, tenant); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	var count int
	if err := st.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM trstctl_recovery.event_ingress_journal
		WHERE tenant_id=$1 AND operation_id=$2`, tenant, operation).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("shared server fixture retained %d ingress journal rows", count)
	}
}

// The next served test creates its own KEK. A workspace install left over
// from this store would make that test attempt to rewrap a foreign ciphertext.
func TestServerFixtureResetsSlackInstall(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	if err := st.WithTenant(ctx, servedTestTenant, func(tx pgx.Tx) error {
		return st.ApplySlackInstalledTx(ctx, tx, store.SlackInstall{
			TenantID: servedTestTenant, TeamID: "T0FIXTURE", BotUserID: "U-FIXTURE",
			SealedBotToken: []byte{1}, InstalledBy: "fixture",
		}, time.Now(), 1)
	}); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	if _, err := st.GetSlackInstall(ctx, servedTestTenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("read Slack install after fixture reset: got %v, want no rows", err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"github.com/jackc/pgx/v5"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const (
	tenantA = "11111111-1111-1111-1111-111111111111"
	tenantB = "22222222-2222-2222-2222-222222222222"
)

var testDSN string

// TestMain starts a single real PostgreSQL (downloaded, no external service) for
// the whole package; the spine is integration-tested against it, never mocked.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "trstctl-pg")
	if err != nil {
		panic(err)
	}
	port := freePort()
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		// Pin the PostgreSQL binary version explicitly so the runtime binary this
		// pulls from Maven Central (outside go.sum) is the one the supply-chain
		// manifest records and CI checksum-verifies + scans. See
		// deploy/supply-chain/embedded-postgres.json.
		Version(embeddedpostgres.V16).
		Port(uint32(port)). // #nosec G115 -- bounded fixture/corpus value packing inside a test (CWE-190)
		RuntimePath(dir + "/rt").
		DataPath(dir + "/data").
		BinariesPath(dir + "/bin"). // per-package (not a shared /tmp dir): the library extracts file-by-file into BinariesPath and only checks bin/ exists, so parallel `go test ./...` packages sharing it race (one sees bin/initdb before bin/postgres lands). The .txz still downloads once to the shared cache.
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
	// Per-test isolation: the whole package shares one database, so reset the
	// read model and the orchestrator's state/outbox tables between tests.
	if _, err := s.SystemPool().Exec(ctx,
		`TRUNCATE trstctl_recovery.restore_activity_tokens, trstctl_recovery.restore_markers, trstctl_recovery.restore_notices,
		          oidc_session_locators, oidc_logout_receipts, oidc_prelogin_states,
		          ca_ceremony_cancel_commands, ca_ceremony_effect_commands, provider_suspend_commands,
		          workload_attester_trust_commands, workload_attester_trust_receipts,
		          identity_terminal_commands, identity_terminal_receipts,
		          certificate_revocation_authority_fences, certificate_revocation_authority_commands,
		          approved_target_event_fences, application_secret_mutation_fences, application_secret_rewrap_gates,
		          deployment_kek_domain,
		          application_secret_tenant_epochs, application_secret_mutation_receipts,
		          secret_sync_jobs, dynamic_secret_leases, secret_sync_workload_identity_sources,
		          workload_attester_trust_sources,
		          secret_store_versions, secret_store,
		          privacy_subject_erasure_preparations,
		          operation_approval_decisions, operation_approval_requests,
		          tenants, tenant_key_domains, projection_tenant_quarantines, projection_applied_event_receipts,
		          idempotency_keys, outbox, rate_limits, audit_checkpoints,
		          owners, issuers, identities, identity_transitions, deployment_targets,
		          agents, agent_bootstrap_tokens, kubernetes_controller_posture, kubernetes_certificate_provenance, kubernetes_cluster_controllers, policy_bindings, tenant_members, attestations, api_tokens, certificates, acme_upstream_ari, certificate_metadata_watermarks, certificate_metadata_receipts,
		          ca_authorities, ca_key_ceremonies, ca_ceremony_approvals,
		          ca_issued_certs, ca_crls, ca_crl_parts, ca_ocsp_responders, credentials, certificate_profiles,
		          discovery_findings, discovery_runs, discovery_schedules, discovery_sources, discovery_segments,
		          notification_routing_policies, notification_test_operations, notification_delivery_receipts,
		          connector_delivery_receipts, lifecycle_rotation_runs, compliance_report_schedules, read_model_snapshots
		 RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	// The projection checkpoint (SPINE-007) is a single-row, system table the
	// shared database persists across tests; reset its watermark to 0 so each test
	// starts from a clean catch-up position (TRUNCATE would drop the seeded row, so
	// reset the value instead).
	if _, err := s.SystemPool().Exec(ctx,
		`UPDATE projection_checkpoint
		    SET applied_seq = 0, breakglass_issue_checked_through = NULL,
		        breakglass_authority_checked_through = NULL,
		        ca_reprotection_name_checked_through = NULL,
		        failed_seq = NULL, last_error = NULL,
		        failed_at = NULL, updated_at = now()
		  WHERE id = 1`); err != nil {
		t.Fatalf("reset projection checkpoint: %v", err)
	}
	// The recovery fence is a seeded deployment-wide singleton, just like the
	// projection checkpoint. Reset its authority rather than truncating the row;
	// Migrate does not re-run an already-recorded migration to recreate it.
	if _, err := s.SystemPool().Exec(ctx,
		`UPDATE secret_sync_recovery_authority
		    SET receiver_io_authorized = true, reason = '', updated_at = now()
		  WHERE singleton`); err != nil {
		t.Fatalf("reset secret-sync recovery authority: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func openLog(t *testing.T) *events.Log {
	t.Helper()
	log, err := eventstest.OpenFixture(context.Background(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("events.Open: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

func tenantRegistered(name string) []byte {
	b, _ := json.Marshal(struct {
		Name string `json:"name"`
	}{name})
	return b
}

// TestRLSDeniesCrossTenantRead is the AN-1 acceptance: a tenant context cannot
// read another tenant's rows.
func TestRLSDeniesCrossTenantRead(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantB, Name: "Beta"}); err != nil {
		t.Fatal(err)
	}

	var sawAll, sawOther int
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM tenants").Scan(&sawAll); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT count(*) FROM tenants WHERE tenant_id = $1", tenantB).Scan(&sawOther)
	}); err != nil {
		t.Fatalf("WithTenant: %v", err)
	}
	if sawAll != 1 {
		t.Errorf("tenant A sees %d rows, want 1 (RLS should hide other tenants)", sawAll)
	}
	if sawOther != 0 {
		t.Errorf("tenant A can see tenant B's row (%d); RLS must deny it", sawOther)
	}
}

func TestEventsProjectIntoReadModel(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	ctx := context.Background()
	p := projections.New(s)

	if _, err := log.Append(ctx, events.Event{Type: "tenant.registered", TenantID: tenantA, Data: tenantRegistered("Acme")}); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{Type: "tenant.registered", TenantID: tenantB, Data: tenantRegistered("Beta")}); err != nil {
		t.Fatal(err)
	}
	if err := p.Project(ctx, log); err != nil {
		t.Fatalf("project: %v", err)
	}

	tenants, err := s.ListTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 2 {
		t.Fatalf("projected %d tenants, want 2", len(tenants))
	}
	byID := map[string]string{}
	for _, tn := range tenants {
		byID[tn.TenantID] = tn.Name
	}
	if byID[tenantA] != "Acme" || byID[tenantB] != "Beta" {
		t.Errorf("read model = %v, want Acme/Beta", byID)
	}
}

// TestRebuildReproducesState replays the log into a truncated read model and
// gets the same state (AN-2: the read model is a projection of the log).
func TestRebuildReproducesState(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	ctx := context.Background()
	p := projections.New(s)

	for _, tc := range []struct{ id, name string }{{tenantA, "Acme"}, {tenantB, "Beta"}} {
		if _, err := log.Append(ctx, events.Event{Type: "tenant.registered", TenantID: tc.id, Data: tenantRegistered(tc.name)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Project(ctx, log); err != nil {
		t.Fatal(err)
	}
	before, err := s.ListTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	after, err := s.ListTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !sameTenants(before, after) {
		t.Errorf("rebuild changed state:\n before=%v\n after =%v", before, after)
	}
}

func sameTenants(a, b []store.Tenant) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].TenantID != b[i].TenantID || a[i].Name != b[i].Name {
			return false
		}
	}
	return true
}

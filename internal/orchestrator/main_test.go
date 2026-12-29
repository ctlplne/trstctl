// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

// In-package integration harness for internal/orchestrator (SPINE-012). The
// orchestrator is the most sensitive spine package — idempotency (AN-5), the
// outbox (AN-6), the append-then-project crash window (SPINE-011), and the
// backoff/dead-letter arithmetic — yet it had zero co-located tests; its behavior
// was exercised only from package projections_test. These tests run against the
// same real embedded PostgreSQL + in-process NATS the rest of the spine uses
// (never mocks), so they are white-box where it matters (claim/skip-locked, the
// crash gap) while staying faithful to production wiring.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// tenantRegisteredJSON builds a tenant.registered payload (the projector decodes
// {"name": ...}).
func tenantRegisteredJSON(name string) []byte {
	b, _ := json.Marshal(struct {
		Name string `json:"name"`
	}{name})
	return b
}

// ownerCreatedJSON builds an owner.created payload matching projections.OwnerCreated.
func ownerCreatedJSON(id, name string) []byte {
	b, _ := json.Marshal(map[string]string{
		"id": id, "kind": "team", "name": name, "email": name + "@example.test",
	})
	return b
}

const (
	tenantA = "11111111-1111-1111-1111-111111111111"
	tenantB = "22222222-2222-2222-2222-222222222222"
)

var testDSN string

// TestMain starts one real PostgreSQL (downloaded once, cached) for the whole
// package; the orchestrator is integration-tested against it, never mocked. The
// embedded-postgres version + binaries path mirror the projections package so the
// supply-chain-pinned binary is reused (deploy/supply-chain/embedded-postgres.json).
func TestMain(m *testing.M) {
	// The remote-lifetime regression starts a separate worker against the
	// parent's owned fixture database so killing it cannot kill that database
	// or reset another worker's durable delivery record.
	if dsn := os.Getenv(remoteLifetimeChildDSN); dsn != "" {
		testDSN = dsn
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "trstctl-orch-pg")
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
	// The package shares one database; reset the spine tables between tests.
	if _, err := s.SystemPool().Exec(ctx,
		`TRUNCATE trstctl_recovery.raw_history_journal,
		          trstctl_recovery.restore_outbox_pairs, trstctl_recovery.recovery_pair_proofs,
		          trstctl_recovery.tenant_key_domain_snapshots, trstctl_recovery.event_ingress_journal,
		          trstctl_recovery.restore_activity_tokens, trstctl_recovery.restore_markers,
		          secret_rotation_schedule_commands, secret_rotation_schedules, migration_runs,
		          projection_tenant_quarantines, projection_applied_event_receipts,
		          tenants, idempotency_keys, outbox, agent_job_attempt_bindings, agent_job_operator_releases,
		          owners, issuers, identities, identity_transitions, deployment_targets, certificates, certificate_metadata_watermarks, certificate_metadata_receipts,
		          certificate_profiles, profile_edit_approvals,
		          discovery_sources, kmip_clients,
		          connector_delivery_receipts, lifecycle_rotation_runs
		 RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := s.SystemPool().Exec(ctx,
		`UPDATE projection_checkpoint
		    SET applied_seq = 0, failed_seq = NULL, last_error = NULL,
		        failed_at = NULL, breakglass_issue_checked_through = NULL,
		        breakglass_authority_checked_through = NULL,
		        ca_reprotection_name_checked_through = NULL, updated_at = now()
		  WHERE id = 1`); err != nil {
		t.Fatalf("reset projection checkpoint: %v", err)
	}
	if _, err := s.SystemPool().Exec(ctx,
		`UPDATE outbox_reconciliation_checkpoint SET reconciled_seq = 0 WHERE id = 1`); err != nil {
		t.Fatalf("reset outbox reconciliation checkpoint: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func openLog(t *testing.T) *events.Log {
	return openLogWithOptions(t)
}

func openLogWithOptions(t *testing.T, opts ...events.OpenOption) *events.Log {
	t.Helper()
	log, err := eventstest.OpenFixture(context.Background(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}, opts...)
	if err != nil {
		t.Fatalf("events.Open: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

// openCommandWorker retains source keys across broker restarts. Each named
// tenant registers through the orchestrator before producing business events.
func openCommandWorker(t *testing.T, st *store.Store, tenants ...string) (*serving.LocalSource, *events.Log, func(), *orchestrator.Orchestrator) {
	t.Helper()
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, closeLog := source.Open(t)
	worker := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	for _, tenant := range tenants {
		if err := worker.RegisterTenant(t.Context(), tenant, "Command worker customer", "register"); err != nil {
			t.Fatal(err)
		}
	}
	return source, log, closeLog, worker
}

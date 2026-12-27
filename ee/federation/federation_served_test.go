// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

const federationTenantA = "11111111-1111-1111-1111-111111111111"

var federationTestPG struct {
	dsn  string
	stop func() error
	dir  string
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "trstctl-ee-federation-pg")
	if err != nil {
		panic(err)
	}
	port := freePort()
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		Version(embeddedpostgres.V16).
		Port(port).
		RuntimePath(dir + "/rt").
		DataPath(dir + "/data").
		BinariesPath(dir + "/bin").
		Logger(io.Discard).
		StartTimeout(60 * time.Second))
	if err := pg.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "embedded postgres start:", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	federationTestPG.dsn = fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres", port)
	federationTestPG.stop = pg.Stop
	federationTestPG.dir = dir
	code := m.Run()
	if federationTestPG.stop != nil {
		_ = federationTestPG.stop()
	}
	if federationTestPG.dir != "" {
		_ = os.RemoveAll(federationTestPG.dir)
	}
	os.Exit(code)
}

// freePort reserves an ephemeral TCP port and reports it as a uint32, the width
// the embedded-postgres builder takes, so no caller needs a width conversion.
func freePort() uint32 {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer func() { _ = l.Close() }()
	p := l.Addr().(*net.TCPAddr).Port
	if p <= 0 || p > math.MaxUint16 {
		panic(fmt.Sprintf("freePort: listener reported out-of-range TCP port %d", p))
	}
	return uint32(p)
}

func TestFederationReplicatesTrustAndReadStateForFailover(t *testing.T) {
	ctx := context.Background()
	sourceStore := newIsolatedFederationTestStore(t, "fed_src")
	targetStore := newIsolatedFederationTestStore(t, "fed_dst")
	sourceLog, _ := serving.NewLocalSource(t, sourceStore, federationNATS(t)).Open(t)
	targetDeps := server.Deps{Store: targetStore}
	serving.NewLocalSource(t, targetStore, federationNATS(t)).OpenForServer(t, &targetDeps)
	targetLog := targetDeps.Log

	sourceProjector := projections.New(sourceStore, projections.WithCanonicalEventSource(sourceLog))
	targetProjector := projections.New(targetStore, projections.WithCanonicalEventSource(targetLog))
	tenantEvent := mustJSON(t, struct {
		Name string `json:"name"`
	}{Name: "Acme East"})
	trustEvent := mustJSON(t, projections.IssuerCreated{
		ID:       "00000000-0000-0000-0000-00000000f001",
		Kind:     string(store.IssuerX509CA),
		Name:     "east-root-ca",
		Chain:    []string{"-----BEGIN CERTIFICATE-----\nsource-trust-root\n-----END CERTIFICATE-----"},
		Internal: true,
	})

	if _, err := sourceLog.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: federationTenantA, Data: tenantEvent}); err != nil {
		t.Fatalf("append source tenant event: %v", err)
	}
	if _, err := sourceLog.Append(ctx, events.Event{Type: projections.EventIssuerCreated, TenantID: federationTenantA, Data: trustEvent}); err != nil {
		t.Fatalf("append source trust event: %v", err)
	}
	if err := sourceProjector.Project(ctx, sourceLog); err != nil {
		t.Fatalf("project source read state: %v", err)
	}

	const (
		rpo = 2 * time.Second
		rto = 2 * time.Second
	)
	targetDeps.FederationFactory = NewFactory(Config{
		Enabled:   true,
		ClusterID: "us-west-passive",
		Region:    "us-west-2",
		Interval:  25 * time.Millisecond,
		RPO:       rpo,
		RTO:       rto,
		Peers: []Peer{{
			ID:        "us-east-primary",
			Region:    "us-east-1",
			SourceLog: sourceLog,
		}},
	})
	target, err := server.Build(ctx, targetDeps)
	if err != nil {
		t.Fatalf("build target cluster: %v", err)
	}
	t.Cleanup(func() { _ = target.Shutdown(context.Background()) })

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go target.RunFederation(runCtx)
	tailErr := make(chan error, 1)
	go func() {
		tailErr <- projections.NewTailWorker(targetLog, targetProjector, nil, 25*time.Millisecond).Run(runCtx)
	}()

	start := time.Now()
	waitForFederatedReadState(t, targetStore, rpo+rto)
	if elapsed := time.Since(start); elapsed > rpo+rto {
		t.Fatalf("federated failover read state became ready after %s, beyond documented RPO+RTO %s", elapsed, rpo+rto)
	}
	cancel()
	select {
	case err := <-tailErr:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("projection tail exited with error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("projection tail did not stop after cancellation")
	}
}

// TestFederationDoesNotLeapOrderedProjectionCheckpointPastPoison pins the
// separation between two cursors. Federation owns the source peer checkpoint,
// but only the ordered local tail can prove that every local sequence is applied.
// Importing and projecting a later peer event must therefore leave an earlier
// local poison marker and the global projection checkpoint untouched.
func TestFederationDoesNotLeapOrderedProjectionCheckpointPastPoison(t *testing.T) {
	ctx := context.Background()
	targetStore := newIsolatedFederationTestStore(t, "fed_poison_dst")
	sourceStore := newIsolatedFederationTestStore(t, "fed_poison_src")
	sourceLog, _ := serving.NewLocalSource(t, sourceStore, federationNATS(t)).Open(t)
	targetLog := openHistoricalFederationLog(t)

	poison, err := targetLog.Append(ctx, events.Event{
		Type:     "aud103.local.projection.poison",
		TenantID: federationTenantA,
		Data:     []byte(`{"cause":"earlier local event cannot project"}`),
	})
	if err != nil {
		t.Fatalf("append earlier local poison: %v", err)
	}
	if err := targetStore.RecordProjectionTailFailure(ctx, poison.Sequence, errors.New("earlier local projection poison")); err != nil {
		t.Fatalf("persist earlier local poison: %v", err)
	}
	before, err := targetStore.ProjectionTailHealth(ctx)
	if err != nil {
		t.Fatalf("read projection health before federation: %v", err)
	}
	if before.AppliedSequence != 0 || before.FailedSequence != poison.Sequence {
		t.Fatalf("projection poison precondition = %+v, want applied=0 failed=%d", before, poison.Sequence)
	}

	sourceEvent, err := sourceLog.Append(ctx, events.Event{
		Type:     projections.EventTenantRegistered,
		TenantID: federationTenantA,
		Data: mustJSON(t, struct {
			Name string `json:"name"`
		}{Name: "Federated Despite Local Poison"}),
	})
	if err != nil {
		t.Fatalf("append source tenant event: %v", err)
	}

	const peerID = "us-east-poison-source"
	worker, err := New(ctx, targetLog, projections.New(targetStore), NewCheckpoints(targetStore), Config{
		Enabled:   true,
		ClusterID: "us-west-poison-target",
		Peers: []Peer{{
			ID:        peerID,
			SourceLog: sourceLog,
		}},
	})
	if err != nil {
		t.Fatalf("construct federation worker: %v", err)
	}
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatalf("import later peer event: %v", err)
	}

	targetHead, err := targetLog.LastSequence(ctx)
	if err != nil {
		t.Fatalf("read target log head: %v", err)
	}
	if targetHead <= poison.Sequence {
		t.Fatalf("target log head = %d, want imported event after poison sequence %d", targetHead, poison.Sequence)
	}
	peerCheckpoint, err := NewCheckpoints(targetStore).FederationCheckpoint(ctx, peerID)
	if err != nil {
		t.Fatalf("read peer checkpoint: %v", err)
	}
	if peerCheckpoint != sourceEvent.Sequence {
		t.Fatalf("peer checkpoint = %d, want imported source sequence %d", peerCheckpoint, sourceEvent.Sequence)
	}
	tenant, err := targetStore.GetTenant(ctx, federationTenantA)
	if err != nil {
		t.Fatalf("read imported tenant projection: %v", err)
	}
	if tenant.Name != "Federated Despite Local Poison" {
		t.Fatalf("imported tenant name = %q, want federated read state", tenant.Name)
	}

	after, err := targetStore.ProjectionTailHealth(ctx)
	if err != nil {
		t.Fatalf("read projection health after federation: %v", err)
	}
	if after.AppliedSequence != before.AppliedSequence ||
		after.FailedSequence != before.FailedSequence ||
		after.LastError != before.LastError ||
		after.FailedAt == nil || before.FailedAt == nil || !after.FailedAt.Equal(*before.FailedAt) {
		t.Fatalf("federation changed ordered-tail health: before=%+v after=%+v", before, after)
	}
}

func waitForFederatedReadState(t *testing.T, st *store.Store, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		tenant, terr := st.GetTenant(context.Background(), federationTenantA)
		issuers, ierr := st.ListIssuers(context.Background(), federationTenantA)
		if terr == nil && tenant.Name == "Acme East" && ierr == nil && len(issuers) == 1 && issuers[0].Name == "east-root-ca" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	tenants, _ := st.ListTenants(context.Background())
	issuers, _ := st.ListIssuers(context.Background(), federationTenantA)
	t.Fatalf("target cluster did not replicate trust/read state in time; tenants=%v issuers=%v", tenants, issuers)
}

func federationNATS(t *testing.T) config.NATS {
	t.Helper()
	return config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}
}

func openProtectedFederationLog(t *testing.T, st *store.Store) *events.Log {
	t.Helper()
	log, _ := serving.NewLocalSource(t, st, federationNATS(t)).Open(t)
	return log
}

// Retained poison and legacy repeated registrations predate current admission.
func openHistoricalFederationLog(t *testing.T) *events.Log {
	t.Helper()
	log, err := eventstest.OpenFixture(context.Background(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open embedded event log: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

func newIsolatedFederationTestStore(t *testing.T, prefix string) *store.Store {
	t.Helper()
	ctx := context.Background()
	base := federationTestPG.dsn
	dbName := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
	admin, err := pgxpool.New(ctx, base)
	if err != nil {
		t.Fatalf("connect postgres admin: %v", err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		admin.Close()
		t.Fatalf("create isolated database: %v", err)
	}
	t.Cleanup(func() {
		admin.Close()
		cleanup, err := pgxpool.New(context.Background(), base)
		if err == nil {
			_, _ = cleanup.Exec(context.Background(), "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)")
			cleanup.Close()
		}
	})
	st, err := store.Open(ctx, databaseDSN(t, base, dbName))
	if err != nil {
		t.Fatalf("open isolated store: %v", err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate isolated store: %v", err)
	}
	return st
}

func databaseDSN(t *testing.T, base, dbName string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse postgres dsn: %v", err)
	}
	u.Path = "/" + dbName
	return u.String()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return b
}

// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/ee/providerservices"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/branding"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

var providerDatabases = serving.Databases{ExtraMigrations: []fs.FS{provider.MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(providerDatabases.Run(m)) }

const servedTestTenant = "11111111-1111-1111-1111-111111111111"

// testDeps is the server's assembly with what the attach file takes from the
// settings and the license.
type testDeps struct {
	server.Deps
	// BillingSync is provider.billing_sync.
	BillingSync config.ProviderBillingSync
	// Writable reports whether the license lets the deliveries send; nil means yes.
	Writable         func() bool
	RequireDirectory bool
	// RMMCheckContext cancels a lookup without canceling the delivery.
	RMMCheckContext func(context.Context) context.Context
	// Unattached builds the server as a program without the Provider services.
	Unattached bool
}

// servedHarness is the assembled control plane with the Provider services
// attached, over a real PostgreSQL and event log.
type servedHarness struct {
	srv    *server.Server
	ts     *httptest.Server
	tenant string
	log    *events.Log
	store  *store.Store
	// orch is the Provider's commands over the served orchestrator.
	orch providerservices.Commands
	// enroll is the agent enrollment authority the deliveries were given.
	enroll agentEnroller
}

type agentEnroller interface {
	EnrollBootstrap(ctx context.Context, token, csrDER []byte) ([]byte, error)
}

func newServedHarness(t *testing.T, protocols config.Protocols, opts ...func(*testDeps)) *servedHarness {
	t.Helper()
	if testing.Short() {
		t.Skip("boots embedded PostgreSQL; skipped in -short")
	}
	st := providerDatabases.Open(t)
	h := &servedHarness{tenant: servedTestTenant, store: st}
	d := testDeps{Deps: server.Deps{Store: st, Protocols: protocols,
		APIOptions: []api.Option{api.WithManagedTenantProvisioner(providerservices.ProvisionManagedTenant)}}}
	for _, o := range opts {
		o(&d)
	}
	nats := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}
	// With event protection, as an installation runs.
	serving.NewLocalSource(t, st, nats).OpenForServer(t, &d.Deps)
	if !d.Unattached {
		gate := provider.RMMActionGate(d.Log, provider.NewPGAccessStore(st), d.RequireDirectory)
		attach := providerservices.OutboxFactory(providerservices.Options{Sync: d.BillingSync,
			BillingWritable: d.Writable, ServicesWritable: d.Writable,
			RMMActionAllowed: func(ctx context.Context, event events.Event) (bool, error) {
				if d.RMMCheckContext != nil {
					ctx = d.RMMCheckContext(ctx)
				}
				return gate(ctx, event)
			}})
		d.LicensedOutboxFactory = func(od editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) {
			h.enroll, _ = od.AgentEnrollment.(agentEnroller)
			return attach(od)
		}
	}
	d.ProviderHandlerFactory = func(orch *orchestrator.Orchestrator, _ api.ProviderTenantServices) (http.Handler, error) {
		h.orch = providerservices.Commands{Orchestrator: orch, LastSequence: d.Log.LastSequence}
		return http.NotFoundHandler(), nil
	}
	srv, err := server.Build(context.Background(), d.Deps)
	if err != nil {
		t.Fatalf("build server: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = srv.Shutdown(ctx)
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	h.srv, h.ts, h.log = srv, ts, d.Log
	return h
}

func registerServedTenant(t *testing.T, h *servedHarness, name string) {
	t.Helper()
	registerServedTenantID(t, h, h.tenant, name)
}

func registerServedTenantID(t *testing.T, h *servedHarness, tenantID, name string) {
	t.Helper()
	if err := h.orch.RegisterTenant(t.Context(), tenantID, name, "register-"+tenantID); err != nil {
		t.Fatalf("register tenant: %v", err)
	}
}

func seedScopedTokenSubject(t *testing.T, st *store.Store, tenant, subject string, scopes ...string) string {
	t.Helper()
	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("generate api token: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenRecord{
		TenantID: tenant, TokenHash: hash, Subject: subject, MintedBy: subject, Scopes: scopes,
	}); err != nil {
		t.Fatalf("seed api token: %v", err)
	}
	token := secrettext.String(raw)
	secret.Wipe(raw)
	return token
}

func doBearer(t *testing.T, ts *httptest.Server, method, path, token, idem string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, ts.URL+path, reader) // #nosec G704 -- the harness's own loopback httptest server (CWE-918)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := ts.Client().Do(req) // #nosec G704 -- the harness's own loopback httptest server (CWE-918)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, out
}

func eventCount(t *testing.T, log *events.Log, tenantID, eventType string) int {
	t.Helper()
	count := 0
	if err := log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID == tenantID && event.Type == eventType {
			count++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return count
}

func writeServedCredentialFile(t *testing.T, name, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil { // #nosec G703 -- test path inside its own tempdir (CWE-22)
		t.Fatal(err)
	}
	return "file:" + path
}

// logBuffer is a concurrency-safe server log the test reads back.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func captureDebugLog(t *testing.T) *logBuffer {
	t.Helper()
	logs := &logBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return logs
}

type tenantBrandSource struct {
	tenant string
	brand  branding.Brand
}

func (s tenantBrandSource) Resolve(_ context.Context, _, tenantID string) branding.Brand {
	if tenantID == s.tenant {
		return s.brand
	}
	return branding.Default()
}

func (tenantBrandSource) TenantForHost(context.Context, string) string { return "" }

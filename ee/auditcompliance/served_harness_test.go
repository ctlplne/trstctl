// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"errors"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/ee/auditcompliance"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

const servedTestTenant = tenantA

// servedHarness is the assembled control plane with the licensed audit
// compliance attached, over a real PostgreSQL and event log.
type servedHarness struct {
	srv    *server.Server
	ts     *httptest.Server
	tenant string
	log    *events.Log
	store  *store.Store
}

func newOperatingServedHarness(t *testing.T, protocols config.Protocols, opts ...func(*server.Deps)) *servedHarness {
	t.Helper()
	if testing.Short() {
		t.Skip("boots embedded PostgreSQL; skipped in -short")
	}
	st := newAuditTestStore(t)
	log, _ := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}).Open(t)
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(t.Context(), servedTestTenant, "Operating tenant fixture", "register-fixture"); err != nil {
		t.Fatal(err)
	}
	auditKey, err := jose.GenerateRSASigningKey("served-report-audit")
	if err != nil {
		t.Fatal(err)
	}
	deps := server.Deps{
		Store: st, Log: log, Protocols: protocols, AuditSigningKey: auditKey,
		AuditComplianceFactory: auditcompliance.Build,
	}
	for _, o := range opts {
		o(&deps)
	}
	srv, err := server.Build(context.Background(), deps)
	if err != nil {
		t.Fatalf("build server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &servedHarness{srv: srv, ts: ts, tenant: servedTestTenant, log: log, store: st}
}

// worker is the licensed report worker the server runs.
func (h *servedHarness) worker(t *testing.T) *auditcompliance.ReportWorker {
	t.Helper()
	w, ok := h.srv.ScheduledReports().(*auditcompliance.ReportWorker)
	if !ok {
		t.Fatal("the licensed report worker is not attached")
	}
	return w
}

// reportAPI is the served reporting the worker builds and verifies through.
func (h *servedHarness) reportAPI(t *testing.T) *api.API {
	t.Helper()
	reports, ok := h.worker(t).Deps().Reports.(*api.API)
	if !ok {
		t.Fatal("the report worker has no served reporting")
	}
	return reports
}

func (h *servedHarness) hasEvent(t *testing.T, eventType string) bool {
	t.Helper()
	found := false
	if err := h.log.Replay(context.Background(), 0, func(e events.Event) error {
		if e.Type == eventType && e.TenantID == h.tenant {
			found = true
		}
		return nil
	}); err != nil {
		t.Fatalf("replay events: %v", err)
	}
	return found
}

func seedScopedToken(t *testing.T, st *store.Store, tenant string, scopes ...string) string {
	t.Helper()
	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("generate api token: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenRecord{
		TenantID: tenant, TokenHash: hash, Subject: "secrets-test", MintedBy: "secrets-test", Scopes: scopes,
	}); err != nil {
		t.Fatalf("seed api token: %v", err)
	}
	token := secrettext.String(raw)
	secret.Wipe(raw)
	return token
}

// secretsReq is an authenticated JSON request against the served handler, with
// a fresh Idempotency-Key for a mutation.
func secretsReq(t *testing.T, h *servedHarness, method, path, token string, body any) (int, []byte) {
	t.Helper()
	idemKey := ""
	if method != http.MethodGet {
		idemKey = method + "-" + uuid.NewString()
	}
	return secretsReqKey(t, h, method, path, token, idemKey, body)
}

func secretsReqKey(t *testing.T, h *servedHarness, method, path, token, idemKey string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.ts.URL+path, rdr) // #nosec G704 -- the harness's own loopback httptest server; the test chooses the path (CWE-918)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	resp, err := h.ts.Client().Do(req) // #nosec G704 -- the harness's own loopback httptest server; the test chooses the path (CWE-918)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// reportWorkerSigner stands in for the licensed isolated report signer.
type reportWorkerSigner struct {
	key         crypto.DigestSigner
	calls       atomic.Int32
	fail        atomic.Bool
	unavailable atomic.Bool
}

func (s *reportWorkerSigner) ExportEvidencePack(context.Context, string, api.ComplianceFramework) (api.ComplianceEvidencePack, error) {
	return api.ComplianceEvidencePack{}, errors.New("unexpected evidence-pack export")
}

func (s *reportWorkerSigner) SignScheduledManifest(_ context.Context, manifest json.RawMessage) (json.RawMessage, error) {
	s.calls.Add(1)
	if s.unavailable.Load() {
		return nil, status.Error(codes.Unavailable, "test isolated signer unavailable")
	}
	if s.fail.Load() {
		return nil, errors.New("test signer unavailable")
	}
	signature, err := crypto.SignMessage(s.key, manifest)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Manifest     json.RawMessage `json:"manifest"`
		Signature    []byte          `json:"signature"`
		PublicKeyDER []byte          `json:"public_key_der"`
	}{manifest, signature, s.key.Public().DER})
}

func (s *reportWorkerSigner) ScheduledVerificationKeyDER() []byte { return s.key.Public().DER }

// familySink records what a local stand-in for a notification channel got.
type familySink struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies map[string][][]byte
}

func newFamilySink(t *testing.T) *familySink {
	t.Helper()
	s := &familySink{bodies: map[string][][]byte{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.bodies[r.URL.Path] = append(s.bodies[r.URL.Path], body)
		s.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func registerServerTestTenant(t *testing.T, st *store.Store, log *events.Log, tenantID, name string) {
	t.Helper()
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(t.Context(), tenantID, name, "register-"+tenantID); err != nil {
		t.Fatal(err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	succapi "trstctl.com/trstctl/internal/succession/api"
	"trstctl.com/trstctl/internal/succession/retirement"
)

const (
	tenantA  = "11111111-1111-1111-1111-111111111111"
	identity = "spiffe://d/id"
)

var testDSN string

func TestMain(m *testing.M) {
	if os.Getenv("PCAS_API_SKIP_PG") == "1" {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "trstctl-pcas-api-pg")
	if err != nil {
		panic(err)
	}
	port := freePort()
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		Version(embeddedpostgres.V16).Port(port).
		RuntimePath(dir + "/rt").DataPath(dir + "/data").BinariesPath(dir + "/bin").
		Logger(io.Discard).StartTimeout(60 * time.Second))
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

// freePort reserves an ephemeral TCP port and returns it as the uint32 that
// embedded-postgres expects, so no narrowing conversion is needed at the call
// site. A TCP port is always in [0, 65535]; anything else means the listener
// address was not what we asked for, which is not recoverable in TestMain.
func freePort() uint32 {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = l.Close() }()
	p := l.Addr().(*net.TCPAddr).Port
	if p < 0 || p > math.MaxUint16 {
		panic(fmt.Sprintf("freePort: ephemeral port %d out of range", p))
	}
	return uint32(p)
}

func openStore(t *testing.T) *corestore.Store {
	t.Helper()
	ctx := context.Background()
	cs, err := corestore.Open(ctx, testDSN)
	if err != nil {
		t.Fatalf("core open: %v", err)
	}
	t.Cleanup(cs.Close)
	if err := cs.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return cs
}

// fakeService records calls so the HTTP contract can be asserted without a database.
type fakeService struct {
	mu           sync.Mutex
	genesisCalls int
	requestCalls int
	lastReq      succapi.RequestSuccessionRequest
	lastAck      succapi.AckRequest
	chainRecords [][]byte
	successorErr error
}

func (f *fakeService) RegisterGenesis(_ context.Context, _ string, req succapi.GenesisRegistrationRequest) (succapi.AsyncRequestResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.genesisCalls++
	return succapi.AsyncRequestResponse{RequestID: "genesis-1", IdentityID: req.IdentityID, Status: "queued"}, nil
}

func (f *fakeService) GetRequestStatus(_ context.Context, _, requestID string) (succapi.RequestStatus, bool, error) {
	return succapi.RequestStatus{RequestID: requestID, Kind: "genesis", Status: "delivered"}, true, nil
}

func (f *fakeService) RequestSuccession(_ context.Context, _ string, req succapi.RequestSuccessionRequest) (succapi.RequestSuccessionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requestCalls++
	f.lastReq = req
	return succapi.RequestSuccessionResponse{
		RequestID: fmt.Sprintf("req-%d", f.requestCalls), IdentityID: req.IdentityID,
		CredentialType: req.CredentialType, TargetAlgorithm: req.TargetAlgorithm, Status: "queued",
	}, nil
}

func (f *fakeService) FetchChain(_ context.Context, _, identityID string) (succapi.ChainResponse, error) {
	return succapi.ChainResponse{IdentityID: identityID, Records: f.chainRecords, Count: len(f.chainRecords)}, nil
}

func (f *fakeService) RecordAck(_ context.Context, _ string, req succapi.AckRequest) (succapi.AckResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastAck = req
	return succapi.AckResponse{AckID: "ack-1", IdentityID: req.IdentityID, Epoch: req.Epoch, RelyingParty: req.RelyingParty, RecordedAt: time.Now()}, nil
}

func (f *fakeService) ConfigureDelegationScope(_ context.Context, _ string, req succapi.DelegationScopeRequest) (succapi.DelegationScopeResponse, error) {
	return succapi.DelegationScopeResponse{RequestID: "delegation-scope-1", ScopeID: req.ScopeID, ParentScopeID: req.ParentScopeID, EpochFloor: req.EpochFloor, Status: "queued", UpdatedAt: time.Now(), StatusURL: "/api/v1/pcas/requests/delegation-scope-1"}, nil
}

func (f *fakeService) RaiseDelegationFloor(_ context.Context, _ string, req succapi.DelegationFloorRequest) (succapi.DelegationScopeResponse, error) {
	return succapi.DelegationScopeResponse{RequestID: "delegation-floor-1", ScopeID: req.ScopeID, EpochFloor: req.EpochFloor, Status: "queued", UpdatedAt: time.Now(), StatusURL: "/api/v1/pcas/requests/delegation-floor-1"}, nil
}

func (f *fakeService) ListDelegationScopes(_ context.Context, _ string) (succapi.DelegationListResponse, error) {
	return succapi.DelegationListResponse{Scopes: []succapi.DelegationScopeState{}, Count: 0}, nil
}

func (f *fakeService) ConfigureRecoveryPolicy(_ context.Context, _ string, req succapi.RecoveryPolicyRequest) (succapi.RecoveryPolicyResponse, error) {
	return succapi.RecoveryPolicyResponse{IdentityID: req.IdentityID, Status: "configured", UpdatedAt: time.Now()}, nil
}

func (f *fakeService) RecoveryPolicy(_ context.Context, _, identityID string) (succapi.RecoveryPolicyState, bool, error) {
	if identityID != identity {
		return succapi.RecoveryPolicyState{}, false, nil
	}
	return succapi.RecoveryPolicyState{IdentityID: identityID, Threshold: 2,
		Roster:       json.RawMessage(`[{"ID":"custodian-1","PubDER":"AQID"},{"ID":"custodian-2","PubDER":"BAUG"}]`),
		TrustRootDER: []byte("root"), UpdatedAt: time.Now()}, true, nil
}

func (f *fakeService) PrepareRecoverySuccessor(_ context.Context, _ string, req succapi.RecoverySuccessorPrepareRequest) (succapi.AsyncRequestResponse, error) {
	return succapi.AsyncRequestResponse{RequestID: "recovery-prepare-1", Status: "queued", QueuedAt: time.Now(), IdentityID: req.IdentityID}, nil
}

func (f *fakeService) GetRecoverySuccessor(_ context.Context, tenantID, identityID string, epoch uint64) (succapi.RecoverySuccessorResponse, error) {
	if f.successorErr != nil {
		return succapi.RecoverySuccessorResponse{}, f.successorErr
	}
	return succapi.RecoverySuccessorResponse{IdentityID: identityID, TenantID: tenantID, Epoch: epoch,
		Algorithm: "ECDSA-P384", Handle: "qa-signer-handle", PublicKeyDER: []byte("qa-public"),
		SignerSignature: []byte("qa-signature"), EventID: "qa-event", RequestID: "recovery-prepare-1"}, nil
}

func TestMissingRecoverySuccessorReturnsStructured404(t *testing.T) {
	a := newAPI(t, &fakeService{successorErr: api.ErrStatus(http.StatusNotFound,
		"recovery successor preparation has not completed")})
	r := httptest.NewRequest(http.MethodGet,
		"/api/v1/pcas/recovery/successors?identity_id="+url.QueryEscape(identity)+"&epoch=2", nil)
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, r)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("missing prepared successor = HTTP %d, want 404: %s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("content type = %q, want application/problem+json", got)
	}
	var problem struct {
		Status int    `json:"status"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &problem); err != nil {
		t.Fatalf("missing successor returned invalid problem JSON: %v", err)
	}
	if problem.Status != http.StatusNotFound || problem.Detail == "" {
		t.Fatalf("missing successor problem = %#v", problem)
	}
}

func TestPreparedRecoverySuccessorReadbackNamesAuthenticatedTenant(t *testing.T) {
	a := newAPI(t, &fakeService{})
	r := httptest.NewRequest(http.MethodGet, "/api/v1/pcas/recovery/successors?identity_id="+url.QueryEscape(identity)+"&epoch=1", nil)
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("successor readback = %d: %s", rr.Code, rr.Body.String())
	}
	var readback map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &readback); err != nil {
		t.Fatal(err)
	}
	if readback["tenant_id"] != tenantA {
		t.Fatalf("signed successor readback has no authenticated tenant binding: %#v", readback)
	}
}

func (f *fakeService) RequestRecovery(_ context.Context, _ string, req succapi.RecoveryRequest) (succapi.AsyncRequestResponse, error) {
	return succapi.AsyncRequestResponse{RequestID: "recovery-1", Status: "queued", QueuedAt: time.Now(), IdentityID: req.IdentityID}, nil
}

func (f *fakeService) RequestFederationImport(_ context.Context, _ string, req succapi.FederationImportRequest) (succapi.AsyncRequestResponse, error) {
	return succapi.AsyncRequestResponse{RequestID: "federation-1", Status: "queued", QueuedAt: time.Now(), Target: req.ForeignDeploymentID, IdentityID: req.IdentityID}, nil
}

func (f *fakeService) RequestKEMRewrap(_ context.Context, _ string, req succapi.KEMRewrapRequest) (succapi.AsyncRequestResponse, error) {
	return succapi.AsyncRequestResponse{RequestID: "kem-1", Status: "queued", QueuedAt: time.Now(), IdentityID: req.IdentityID}, nil
}

func (f *fakeService) RegisterIssuerAuthority(_ context.Context, _ string, req succapi.IssuerAuthorityRequest) (succapi.IssuerAuthorityResponse, error) {
	return succapi.IssuerAuthorityResponse{IssuerID: req.IssuerID, IdentityID: req.IdentityID, CurrentEpoch: req.CurrentEpoch, CAKeyHandle: req.CAKeyHandle, Status: "registered", UpdatedAt: time.Now()}, nil
}

func (f *fakeService) IssueIssuerLeaf(_ context.Context, _ string, req succapi.IssueLeafRequest) (succapi.IssueLeafResponse, error) {
	return succapi.IssueLeafResponse{IssuerID: req.IssuerID, IdentityID: identity, Epoch: 1, RotationVersion: req.RotationVersion, CertDER: []byte("cert"), IssuedAt: time.Now()}, nil
}

func (f *fakeService) IssueStapledLeaf(_ context.Context, _ string, req succapi.IssueStapledLeafRequest) (succapi.IssueLeafResponse, error) {
	return succapi.IssueLeafResponse{IssuerID: req.IssuerID, IdentityID: identity, Epoch: 1, CertDER: []byte("cert"), IssuedAt: time.Now()}, nil
}

func (f *fakeService) RewrapStatus(_ context.Context, _ string, identityID string, predecessorEpoch uint64) (succapi.RewrapStatusResponse, error) {
	return succapi.RewrapStatusResponse{IdentityID: identityID, PredecessorEpoch: predecessorEpoch, Jobs: []succapi.RewrapJobState{}, Complete: true, CheckedAt: time.Now()}, nil
}

func (f *fakeService) ConfigureRetirementPolicy(_ context.Context, _ string, req succapi.RetirementPolicyRequest) (succapi.RetirementPolicyResponse, error) {
	return succapi.RetirementPolicyResponse{IdentityID: req.IdentityID, PredecessorEpoch: req.PredecessorEpoch, Threshold: req.Threshold, Roster: req.Roster, Status: "active", UpdatedAt: time.Now()}, nil
}

func (f *fakeService) RetirementStatus(_ context.Context, _ string, identityID string, predecessorEpoch uint64) (succapi.RetirementPolicyResponse, bool, error) {
	return succapi.RetirementPolicyResponse{IdentityID: identityID, PredecessorEpoch: predecessorEpoch, Threshold: 1, Status: "active", UpdatedAt: time.Now(), RewrapComplete: true}, true, nil
}

func TestRetirementPolicyRejectsUnreachableOrUnusableRoster(t *testing.T) {
	key, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	publicDER := key.Public().DER
	a := newAPI(t, succapi.NewService(nil, nil, nil))
	for i, tc := range []struct {
		name      string
		threshold int
		roster    []map[string]any
		window    uint64
	}{
		{name: "quorum exceeds one member", threshold: 2, roster: []map[string]any{{"relying_party": "rp1", "public_der": publicDER}}},
		{name: "duplicate names do not count twice", threshold: 2, roster: []map[string]any{{"relying_party": "rp1", "public_der": publicDER}, {"relying_party": "rp1", "public_der": publicDER}}},
		{name: "invalid public key", threshold: 1, roster: []map[string]any{{"relying_party": "rp1", "public_der": []byte("not DER")}}},
		{name: "blank relying party", threshold: 1, roster: []map[string]any{{"relying_party": " ", "public_der": publicDER}}},
		{name: "unrepresentable window", threshold: 1, roster: []map[string]any{{"relying_party": "rp1", "public_der": publicDER}}, window: 9_223_372_037},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"identity_id": identity, "predecessor_epoch": 0, "threshold": tc.threshold,
				"roster": tc.roster, "validity_window_seconds": tc.window,
			})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/retirement/policies", bytes.NewReader(body))
			r.Header.Set("Idempotency-Key", fmt.Sprintf("bad-policy-%d", i))
			rr := httptest.NewRecorder()
			a.ServeHTTP(rr, r)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("invalid retirement policy HTTP %d, want 400: %s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestRecoveryPolicyRejectsMissingRootAndUnreachableRoster(t *testing.T) {
	key, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	publicDER := key.Public().DER
	member := map[string]any{"ID": "custodian-1", "PubDER": publicDER}
	a := newAPI(t, succapi.NewService(nil, nil, nil))
	for i, tc := range []struct {
		name      string
		threshold int
		roster    any
		root      []byte
	}{
		{name: "missing trust root", threshold: 1, roster: []any{member}},
		{name: "empty roster", threshold: 2, roster: []any{}, root: publicDER},
		{name: "duplicate identities do not form quorum", threshold: 2, roster: []any{member, member}, root: publicDER},
		{name: "duplicate keys do not form quorum", threshold: 2, roster: []any{member, map[string]any{"ID": "custodian-2", "PubDER": publicDER}}, root: publicDER},
		{name: "invalid approver key", threshold: 1, roster: []any{map[string]any{"ID": "custodian-1", "PubDER": []byte("not DER")}}, root: publicDER},
		{name: "invalid trust root", threshold: 1, roster: []any{member}, root: []byte("not DER")},
		{name: "malformed roster", threshold: 1, roster: map[string]any{"member": member}, root: publicDER},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"identity_id": identity, "threshold": tc.threshold,
				"roster": tc.roster, "trust_root_der": tc.root,
			})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/recovery/policies", bytes.NewReader(body))
			r.Header.Set("Idempotency-Key", fmt.Sprintf("bad-recovery-policy-%d", i))
			rr := httptest.NewRecorder()
			a.ServeHTTP(rr, r)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("invalid recovery policy HTTP %d, want 400: %s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestRecoveryPolicyReadbackIsScopedAndComplete(t *testing.T) {
	a := newAPI(t, &fakeService{})
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/api/v1/pcas/recovery/policies?identity_id=" + url.QueryEscape(identity), http.StatusOK},
		{"/api/v1/pcas/recovery/policies?identity_id=missing", http.StatusNotFound},
		{"/api/v1/pcas/recovery/policies", http.StatusBadRequest},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rr := httptest.NewRecorder()
		a.ServeHTTP(rr, r)
		if rr.Code != tc.code {
			t.Fatalf("GET %s = %d, want %d: %s", tc.path, rr.Code, tc.code, rr.Body.String())
		}
		if tc.code == http.StatusOK {
			var got succapi.RecoveryPolicyState
			if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.IdentityID != identity || got.Threshold != 2 || len(got.Roster) == 0 || string(got.TrustRootDER) != "root" {
				t.Fatalf("incomplete policy readback: %+v", got)
			}
		}
	}
}

func (f *fakeService) LatestCheckpoint(_ context.Context, _, identityID string) (succapi.CheckpointResponse, bool, error) {
	return succapi.CheckpointResponse{IdentityID: identityID, Epoch: 1, IssuedAt: time.Now()}, true, nil
}

func (f *fakeService) PostureReport(_ context.Context, _, identityID string) (succapi.PostureReportResponse, bool, error) {
	return succapi.PostureReportResponse{IdentityID: identityID, TenantID: tenantA, Algorithm: "ECDSA-P256", Epoch: 1, Signature: []byte("sig"), IssuedAt: time.Now()}, true, nil
}

func (f *fakeService) ListFederationBridges(context.Context, string) (succapi.FederationBridgeListResponse, error) {
	return succapi.FederationBridgeListResponse{Bridges: []succapi.FederationBridgeResponse{}, Count: 0}, nil
}

func (f *fakeService) ListMisissuance(context.Context, string) (succapi.MisissuanceListResponse, error) {
	return succapi.MisissuanceListResponse{Findings: []succapi.MisissuanceResponse{}, Count: 0}, nil
}

var pcasRole = authz.Role{Name: "pcas-operator", Permissions: []authz.Permission{authz.CertsWrite, authz.CertsIssue, authz.CertsRead, authz.KeysWrite}}

func TestPCASManagedLeafRoutesRequireCertsIssue(t *testing.T) {
	for _, route := range succapi.Routes(&fakeService{}) {
		if route.OperationID != "issuePCASIssuerLeaf" && route.OperationID != "issuePCASStapledLeaf" {
			continue
		}
		if route.Permission != authz.CertsIssue {
			t.Errorf("%s permission = %s, want certs:issue like the managed CA leaf route", route.OperationID, route.Permission)
		}
	}
}

func TestPCASManagedLeafRoutesDenyCertsWriteOnlyPrincipal(t *testing.T) {
	cs := openStore(t)
	writer := authz.Role{Name: "pcas-writer-only", Permissions: []authz.Permission{authz.CertsWrite}}
	issuer := authz.Role{Name: "pcas-issuer", Permissions: []authz.Permission{authz.CertsIssue}}
	principal := authz.Principal{TenantID: tenantA, Subject: "writer", Grants: []authz.Grant{{Role: writer, Scope: authz.Scope{TenantID: tenantA}}}}
	a := api.New(cs, orchestrator.NewIdempotency(cs), nil,
		api.WithLicensedRoutes(succapi.Routes(&fakeService{})...), api.WithRoles(writer, issuer),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return principal, nil }))
	for _, path := range []string{"/api/v1/pcas/issuers/leaf", "/api/v1/pcas/staple/leaf"} {
		request := func(key string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{"issuer_id":"qa","csr_der":"Y3Ny"}`))
			r.Header.Set("Idempotency-Key", key)
			rr := httptest.NewRecorder()
			a.ServeHTTP(rr, r)
			return rr
		}
		if got := request("writer-" + path); got.Code != http.StatusForbidden {
			t.Fatalf("%s writer-only response = %d: %s", path, got.Code, got.Body.String())
		}
		principal = authz.Principal{TenantID: tenantA, Subject: "issuer", Grants: []authz.Grant{{Role: issuer, Scope: authz.Scope{TenantID: tenantA}}}}
		if got := request("issuer-" + path); got.Code != http.StatusCreated {
			t.Fatalf("%s issuer response = %d: %s", path, got.Code, got.Body.String())
		}
		principal = authz.Principal{TenantID: tenantA, Subject: "writer", Grants: []authz.Grant{{Role: writer, Scope: authz.Scope{TenantID: tenantA}}}}
	}
}

func newAPI(t *testing.T, svc succapi.Service) *api.API {
	t.Helper()
	cs := openStore(t)
	idem := orchestrator.NewIdempotency(cs)
	principal := authz.Principal{TenantID: tenantA, Subject: "op", Grants: []authz.Grant{{Role: pcasRole, Scope: authz.Scope{TenantID: tenantA}}}}
	opts := []api.Option{
		api.WithLicensedRoutes(succapi.Routes(svc)...),
		api.WithRoles(pcasRole),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return principal, nil }),
	}
	return api.New(cs, idem, nil, opts...)
}

func TestDelegationFloorOverflowRejectedAtBothMutationRoutes(t *testing.T) {
	a := newAPI(t, &fakeService{})
	for _, route := range []string{"/api/v1/pcas/delegation/scopes", "/api/v1/pcas/delegation/floors"} {
		r := httptest.NewRequest(http.MethodPost, route, bytes.NewBufferString(`{"scope_id":"root","epoch_floor":9223372036854775808}`))
		r.Header.Set("Idempotency-Key", "overflow-"+route)
		rr := httptest.NewRecorder()
		a.ServeHTTP(rr, r)
		if rr.Code != http.StatusBadRequest || !bytes.Contains(rr.Body.Bytes(), []byte("epoch_floor")) {
			t.Fatalf("%s accepted out-of-range floor: HTTP %d: %s", route, rr.Code, rr.Body.String())
		}
	}
	svc := succapi.NewService(nil, nil, nil)
	if _, err := svc.ConfigureDelegationScope(context.Background(), tenantA, succapi.DelegationScopeRequest{
		ScopeID: "root", EpochFloor: uint64(math.MaxInt64) + 1,
	}); err == nil || !bytes.Contains([]byte(err.Error()), []byte("epoch_floor")) {
		t.Fatalf("direct service call did not reject overflow before outbox admission: %v", err)
	}
}

func TestFederationImportRejectsStringEncodedRecords(t *testing.T) {
	a := newAPI(t, &fakeService{})
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"genesis string", `{"foreign_deployment_id":"west","local_deployment_id":"east","identity_id":"spiffe://d/id","foreign_trust_root_der":"cm9vdA==","foreign_genesis":"e30="}`, http.StatusBadRequest},
		{"chain string", `{"foreign_deployment_id":"west","local_deployment_id":"east","identity_id":"spiffe://d/id","foreign_trust_root_der":"cm9vdA==","foreign_genesis":{},"foreign_chain":["e30="]}`, http.StatusBadRequest},
		{"record objects", `{"foreign_deployment_id":"west","local_deployment_id":"east","identity_id":"spiffe://d/id","foreign_trust_root_der":"cm9vdA==","foreign_genesis":{},"foreign_chain":[{}]}`, http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/federation/imports", bytes.NewBufferString(tc.body))
			r.Header.Set("Idempotency-Key", "federation-shape-"+tc.name)
			rr := httptest.NewRecorder()
			a.ServeHTTP(rr, r)
			if rr.Code != tc.want {
				t.Fatalf("HTTP %d, want %d: %s", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

func TestGenesisRegistration_IdempotencyRBACAndStatus(t *testing.T) {
	svc := &fakeService{}
	a := newAPI(t, svc)
	body := `{"identity_id":"spiffe://d/new","algorithm":"ECDSA-P256","deployment_scope":"spiffe://d"}`
	do := func(key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/genesis", bytes.NewBufferString(body))
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		rr := httptest.NewRecorder()
		a.ServeHTTP(rr, r)
		return rr
	}
	if rr := do(""); rr.Code != http.StatusBadRequest {
		t.Fatalf("missing idempotency key = %d, want 400: %s", rr.Code, rr.Body.String())
	}
	first, replay := do("genesis-key"), do("genesis-key")
	if first.Code != http.StatusAccepted || replay.Code != http.StatusAccepted || first.Body.String() != replay.Body.String() {
		t.Fatalf("idempotent genesis responses = %d/%d, body=%s/%s", first.Code, replay.Code, first.Body.String(), replay.Body.String())
	}
	if svc.genesisCalls != 1 {
		t.Fatalf("genesis service calls = %d, want 1", svc.genesisCalls)
	}
	status := httptest.NewRequest(http.MethodGet, "/api/v1/pcas/requests/genesis-1", nil)
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, status)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"status":"delivered"`)) {
		t.Fatalf("status readback = %d, %s", rr.Code, rr.Body.String())
	}

	cs := openStore(t)
	readOnly := authz.Role{Name: "pcas-reader", Permissions: []authz.Permission{authz.CertsRead}}
	principal := authz.Principal{TenantID: tenantA, Subject: "reader", Grants: []authz.Grant{{Role: readOnly, Scope: authz.Scope{TenantID: tenantA}}}}
	deniedAPI := api.New(cs, orchestrator.NewIdempotency(cs), nil,
		api.WithLicensedRoutes(succapi.Routes(svc)...), api.WithRoles(readOnly),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return principal, nil }))
	r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/genesis", bytes.NewBufferString(body))
	r.Header.Set("Idempotency-Key", "reader-genesis")
	rr = httptest.NewRecorder()
	deniedAPI.ServeHTTP(rr, r)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("read-only genesis = %d, want 403: %s", rr.Code, rr.Body.String())
	}
}

// TestRequestSuccession_Idempotent: a replayed Idempotency-Key returns the original
// result and the service mints the request exactly once (PCAS-claim-6).
func TestRequestSuccession_Idempotent(t *testing.T) {
	svc := &fakeService{}
	a := newAPI(t, svc)
	body := `{"identity_id":"spiffe://d/id","credential_type":"x509","target_algorithm":"ML-DSA-65","authorization":{"payload":{"nonce":"approved"},"sig":"AQID"}}`

	do := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/successions", bytes.NewBufferString(body))
		r.Header.Set("Idempotency-Key", "key-1")
		rr := httptest.NewRecorder()
		a.ServeHTTP(rr, r)
		return rr
	}
	first := do()
	if first.Code != http.StatusAccepted {
		t.Fatalf("first POST = %d body=%s, want 202", first.Code, first.Body.String())
	}
	second := do()
	if second.Code != http.StatusAccepted {
		t.Fatalf("replay POST = %d, want 202", second.Code)
	}
	if first.Body.String() != second.Body.String() {
		t.Fatalf("idempotent replay returned a different body:\n%s\n%s", first.Body.String(), second.Body.String())
	}
	if svc.requestCalls != 1 {
		t.Fatalf("service invoked %d times, want exactly 1 (idempotent)", svc.requestCalls)
	}
}

// TestRequestSuccession_MissingIdempotencyKey: a mutation without Idempotency-Key is
// refused (AN-5).
func TestRequestSuccession_MissingIdempotencyKey(t *testing.T) {
	a := newAPI(t, &fakeService{})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/successions", bytes.NewBufferString(`{"identity_id":"x","credential_type":"x509","target_algorithm":"ML-DSA-65"}`))
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, r)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("missing Idempotency-Key = %d, want 400", rr.Code)
	}
}

func TestCR332RequestSuccessionRejectsMissingApproval(t *testing.T) {
	svc := &fakeService{}
	a := newAPI(t, svc)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/successions", bytes.NewBufferString(`{"identity_id":"spiffe://d/id","credential_type":"x509","target_algorithm":"ML-DSA-65"}`))
	r.Header.Set("Idempotency-Key", "cr332-no-approval")
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, r)
	if rr.Code != http.StatusBadRequest || svc.requestCalls != 0 {
		t.Fatalf("missing approval: status=%d service calls=%d, want 400 and no enqueued request", rr.Code, svc.requestCalls)
	}
}

// TestIdentityTypes_X509_SSH_SVID_Token_Secret: every PCAS-claim-9 credential type
// round-trips the API end-to-end; a type outside the genus is rejected (PCAS-claim-9).
func TestIdentityTypes_X509_SSH_SVID_Token_Secret(t *testing.T) {
	svc := &fakeService{}
	a := newAPI(t, svc)
	for i, ct := range []string{"x509", "ssh", "workload-svid", "api-token", "secret"} {
		body := fmt.Sprintf(`{"identity_id":"spiffe://d/%d","credential_type":%q,"target_algorithm":"ML-DSA-65","authorization":{"payload":{"nonce":"approved"},"sig":"AQID"}}`, i, ct)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/successions", bytes.NewBufferString(body))
		r.Header.Set("Idempotency-Key", fmt.Sprintf("k-%s", ct))
		rr := httptest.NewRecorder()
		a.ServeHTTP(rr, r)
		if rr.Code != http.StatusAccepted {
			t.Fatalf("credential type %q = %d body=%s, want 202", ct, rr.Code, rr.Body.String())
		}
		var resp succapi.RequestSuccessionResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.CredentialType != ct {
			t.Fatalf("credential_type round-trip = %q, want %q", resp.CredentialType, ct)
		}
	}
	// Outside the genus → 400.
	r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/successions", bytes.NewBufferString(`{"identity_id":"x","credential_type":"kerberos","target_algorithm":"ML-DSA-65"}`))
	r.Header.Set("Idempotency-Key", "k-bad")
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, r)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("out-of-genus credential type = %d, want 400", rr.Code)
	}
}

// TestChain_Verifiable: the GET chain response decodes to records that verify with
// the succession verifier (PCAS-07's offline check) — PCAS-claim-9 / acceptance 2.
func TestChain_Verifiable(t *testing.T) {
	sc, err := succession.BuildSampleChain(crypto.NewSoftwareBackend(), "spiffe://d", identity, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	encoded := make([][]byte, 0, len(sc.Records))
	for _, rec := range sc.Records {
		b, _ := json.Marshal(rec)
		encoded = append(encoded, b)
	}
	svc := &fakeService{chainRecords: encoded}
	a := newAPI(t, svc)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/pcas/chain?identity_id="+url.QueryEscape(identity), nil)
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET chain = %d body=%s, want 200", rr.Code, rr.Body.String())
	}
	var resp succapi.ChainResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Count != len(sc.Records) {
		t.Fatalf("chain count = %d, want %d", resp.Count, len(sc.Records))
	}
	var records []succession.SuccessionRecord
	for _, b := range resp.Records {
		var rec succession.SuccessionRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Fatalf("decode fetched record: %v", err)
		}
		records = append(records, rec)
	}
	if err := succession.VerifyChain(sc.Genesis, records, 0); err != nil {
		t.Fatalf("fetched chain does not verify offline (PCAS-07): %v", err)
	}
}

// TestAck_SignatureRequiredAndCountable: a signed ack is accepted and preserves the
// signature + identity/epoch binding intact, so PCAS-10 counts it; a stripped-signature
// ack is refused at ingestion (PCAS-claim-3 inputs).
func TestAck_SignatureRequiredAndCountable(t *testing.T) {
	svc := &fakeService{}
	a := newAPI(t, svc)

	// Stripped signature → 400.
	noSig := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/acks", bytes.NewBufferString(`{"identity_id":"spiffe://d/id","epoch":1,"relying_party":"rp1","signature":""}`))
	noSig.Header.Set("Idempotency-Key", "ack-nosig")
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, noSig)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("unsigned ack = %d, want 400", rr.Code)
	}

	// Signed ack → 202, and the captured ack is countable by the PCAS-10 quorum.
	rpKey, _ := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	sig, err := retirement.SignAck(rpKey, tenantA, identity, 1, "rp1")
	if err != nil {
		t.Fatal(err)
	}
	ackBody, _ := json.Marshal(succapi.AckRequest{IdentityID: identity, Epoch: 1, RelyingParty: "rp1", Signature: sig})
	signed := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/acks", bytes.NewReader(ackBody))
	signed.Header.Set("Idempotency-Key", "ack-signed")
	rr2 := httptest.NewRecorder()
	a.ServeHTTP(rr2, signed)
	if rr2.Code != http.StatusAccepted {
		t.Fatalf("signed ack = %d body=%s, want 202", rr2.Code, rr2.Body.String())
	}
	// The service received the signature + identity/epoch binding intact.
	if svc.lastAck.IdentityID != identity || svc.lastAck.Epoch != 1 || svc.lastAck.RelyingParty != "rp1" || !bytes.Equal(svc.lastAck.Signature, sig) {
		t.Fatalf("ack binding not preserved through the API: %+v", svc.lastAck)
	}
	// Reconstruct the ledger ack and prove PCAS-10 counts it.
	countable := retirement.SignedAck{
		TenantID: tenantA, IdentityID: svc.lastAck.IdentityID, Epoch: svc.lastAck.Epoch,
		RelyingParty: svc.lastAck.RelyingParty, RecordedAt: time.Now(), Signature: svc.lastAck.Signature,
	}
	q := retirement.EvaluateQuorum([]retirement.SignedAck{countable},
		retirement.Target{TenantID: tenantA, IdentityID: identity, Epoch: 1},
		retirement.Roster{"rp1": rpKey.Public().DER}, retirement.QuorumPolicy{Threshold: 1}, time.Now())
	if !q.Met {
		t.Fatal("ack recorded via the API is not countable by the PCAS-10 quorum")
	}
}

func (f *fakeService) RegisterKEMDataKey(context.Context, string, succapi.KEMDataKeyRequest) (succapi.KEMDataKeyResponse, error) {
	return succapi.KEMDataKeyResponse{}, nil
}

func (f *fakeService) ListKEMDataKeys(_ context.Context, _ string, identityID string, epoch uint64, _, _ string, _ int) (succapi.KEMDataKeyListResponse, error) {
	return succapi.KEMDataKeyListResponse{IdentityID: identityID, Epoch: epoch, Items: []succapi.KEMDataKeyResponse{}}, nil
}

func (f *fakeService) KEMPublicKey(context.Context, string, string, uint64) (succapi.KEMPublicKeyResponse, bool, error) {
	return succapi.KEMPublicKeyResponse{}, false, nil
}

func TestDelegationScopeIDBoundAtBothMutationRoutes(t *testing.T) {
	a := newAPI(t, &fakeService{})
	long := strings.Repeat("a", 129)
	for i, tc := range []struct{ route, body string }{
		{"/api/v1/pcas/delegation/scopes", `{"scope_id":"` + long + `","epoch_floor":1}`},
		{"/api/v1/pcas/delegation/scopes", `{"scope_id":"ok","parent_scope_id":"` + long + `","epoch_floor":1}`},
		{"/api/v1/pcas/delegation/scopes", `{"scope_id":"bad id","epoch_floor":1}`},
		{"/api/v1/pcas/delegation/scopes", `{"scope_id":"ok","parent_scope_id":"p;q","epoch_floor":1}`},
		{"/api/v1/pcas/delegation/floors", `{"scope_id":"` + long + `","epoch_floor":1}`},
		{"/api/v1/pcas/delegation/floors", `{"scope_id":"aé","epoch_floor":1}`},
	} {
		r := httptest.NewRequest(http.MethodPost, tc.route, bytes.NewBufferString(tc.body))
		r.Header.Set("Idempotency-Key", fmt.Sprintf("id-bound-%d", i))
		rr := httptest.NewRecorder()
		a.ServeHTTP(rr, r)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("case %d accepted: HTTP %d: %s", i, rr.Code, rr.Body.String())
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/pcas/delegation/scopes", bytes.NewBufferString(`{"scope_id":"qa-root","parent_scope_id":"org:1/x.y_z","epoch_floor":1}`))
	r.Header.Set("Idempotency-Key", "id-bound-ok")
	rr := httptest.NewRecorder()
	a.ServeHTTP(rr, r)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("valid ids refused: HTTP %d: %s", rr.Code, rr.Body.String())
	}
	svc := succapi.NewService(nil, nil, nil)
	if _, err := svc.RaiseDelegationFloor(context.Background(), tenantA, succapi.DelegationFloorRequest{ScopeID: long, EpochFloor: 1}); err == nil || !strings.Contains(err.Error(), "scope_id") {
		t.Fatalf("direct service call accepted an over-long scope id: %v", err)
	}
}

// TestN0270RetirementRosterNeedsKeyAuthority proves the routes that set the retirement
// roster and threshold require keys:write, while relying-party acknowledgments stay
// certs:write, so an acknowledger cannot also define the quorum that gates zeroization.
func TestN0270RetirementRosterNeedsKeyAuthority(t *testing.T) {
	want := map[string]authz.Permission{
		"/api/v1/pcas/retirement/policies": authz.KeysWrite,
		"/api/v1/pcas/acks":                authz.CertsWrite,
	}
	seen := 0
	for _, r := range succapi.Routes(succapi.NewService(nil, nil, nil)) {
		if p, ok := want[r.Path]; ok && r.Method == http.MethodPost {
			seen++
			if r.Permission != p {
				t.Errorf("%s permission = %v, want %v", r.Path, r.Permission, p)
			}
		}
	}
	if seen != len(want) {
		t.Fatalf("matched %d of %d routes", seen, len(want))
	}
}

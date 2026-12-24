// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	coreapi "trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/idem"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/license/licensetest"
	"trstctl.com/trstctl/internal/orchestrator"
	reconcileapi "trstctl.com/trstctl/internal/reconcile/api"
	"trstctl.com/trstctl/internal/reconcile/canon"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
	"trstctl.com/trstctl/internal/reconcile/witness"
	corestore "trstctl.com/trstctl/internal/store"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"
)

const quarantineTenant = "11111111-1111-4111-8111-000000000054"

// An operator sees what reconciliation holds in quarantine and releases it only
// with an override signed by a configured operator key, for the caller's own
// tenant (N0054). Before this nothing could release a quarantine at all.
func TestN0054QuarantineSurfaceReleasesOnlyASignedOverride(t *testing.T) {
	ctx := context.Background()
	opsKey := mustGenerate(t)
	mgr, evidence := quarantinedManager(t, map[string]crypto.PublicKey{"ops-key": opsKey.Public()})
	srv, as := quarantineAPI(t, mgr)

	var list reconcileapi.QuarantineList
	if res := serve(srv, as("reader"), http.MethodGet, "/api/v1/reconcile/quarantines", "", nil); res.Code != http.StatusOK {
		t.Fatalf("list: %d %s", res.Code, res.Body)
	} else if err := json.Unmarshal(res.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if !list.OverrideConfigured || len(list.Quarantines) != 1 || list.Quarantines[0].AuthorityID != "vault" ||
		len(list.Quarantines[0].WitnessAuthorities) != 2 {
		t.Fatalf("list = %+v", list)
	}

	good := signOverride(t, opsKey, quarantineTenant, evidence.Body.WitnessID)
	// A reader cannot release.
	if res := serve(srv, as("reader"), http.MethodPost, "/api/v1/reconcile/quarantines/release", "reader-1", good); res.Code != http.StatusForbidden {
		t.Fatalf("reader release: %d %s", res.Code, res.Body)
	}
	// An override signed for another tenant is never applied here.
	other := signOverride(t, opsKey, "22222222-2222-4222-8222-000000000054", evidence.Body.WitnessID)
	if res := serve(srv, as("operator"), http.MethodPost, "/api/v1/reconcile/quarantines/release", "other-1", other); res.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant override: %d %s", res.Code, res.Body)
	}
	// A signature by any other key, presented under the configured key id, is refused.
	forged := signOverride(t, mustGenerate(t), quarantineTenant, evidence.Body.WitnessID)
	if res := serve(srv, as("operator"), http.MethodPost, "/api/v1/reconcile/quarantines/release", "forged-1", forged); res.Code != http.StatusConflict {
		t.Fatalf("forged override: %d %s", res.Code, res.Body)
	}
	if open, _ := mgr.State().HasOpenTenantQuarantine(ctx, quarantineTenant); !open {
		t.Fatal("a refused override released the quarantine")
	}

	res := serve(srv, as("operator"), http.MethodPost, "/api/v1/reconcile/quarantines/release", "release-1", good)
	if res.Code != http.StatusOK {
		t.Fatalf("release: %d %s", res.Code, res.Body)
	}
	var released reconcileapi.QuarantineRelease
	if err := json.Unmarshal(res.Body.Bytes(), &released); err != nil {
		t.Fatal(err)
	}
	if !released.Released || released.Record.Open || released.Record.AuthorityID != "vault" {
		t.Fatalf("release = %+v", released)
	}
	// The same request replays the recorded response.
	if again := serve(srv, as("operator"), http.MethodPost, "/api/v1/reconcile/quarantines/release", "release-1", good); again.Code != http.StatusOK || again.Body.String() != res.Body.String() {
		t.Fatalf("replayed release: %d %s", again.Code, again.Body)
	}
	decision, err := mgr.Admit(ctx, editionseam.AdmissionRequest{
		TenantID: quarantineTenant, Operation: "renew", IdentityID: "identity-1", IdempotencyKey: "after-override",
	})
	if err != nil || !decision.Allowed {
		t.Fatalf("admission after the override = %+v err=%v", decision, err)
	}
	list = reconcileapi.QuarantineList{}
	if res := serve(srv, as("reader"), http.MethodGet, "/api/v1/reconcile/quarantines", "", nil); res.Code != http.StatusOK {
		t.Fatalf("list after release: %d", res.Code)
	} else if err := json.Unmarshal(res.Body.Bytes(), &list); err != nil || len(list.Quarantines) != 0 {
		t.Fatalf("list after release = %+v err=%v", list, err)
	}
}

// With no override key configured the release route accepts nothing, and the
// list says so.
func TestN0054QuarantineOverrideNeedsAConfiguredKey(t *testing.T) {
	opsKey := mustGenerate(t)
	mgr, evidence := quarantinedManager(t, nil)
	srv, as := quarantineAPI(t, mgr)
	res := serve(srv, as("operator"), http.MethodPost, "/api/v1/reconcile/quarantines/release", "unconfigured-1",
		signOverride(t, opsKey, quarantineTenant, evidence.Body.WitnessID))
	if res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "no quarantine override keys") {
		t.Fatalf("unconfigured release: %d %s", res.Code, res.Body)
	}
	var list reconcileapi.QuarantineList
	if res := serve(srv, as("reader"), http.MethodGet, "/api/v1/reconcile/quarantines", "", nil); res.Code != http.StatusOK {
		t.Fatalf("list: %d", res.Code)
	} else if err := json.Unmarshal(res.Body.Bytes(), &list); err != nil || list.OverrideConfigured || len(list.Quarantines) != 1 {
		t.Fatalf("list = %+v err=%v", list, err)
	}
}

// XREC is free core (AN-9): a commercial license past its renewal grace period
// puts commercial routes read-only, but must never refuse the signed quarantine
// release, which an operator needs precisely to unblock issuance.
func TestQuarantineReleaseIsACoreRouteUnderAnExpiredLicense(t *testing.T) {
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Date(2026, 6, 27, 13, 0, 0, 0, time.UTC) // far past the grace period
	raw, err := license.Sign(license.Claims{
		V: license.LicenseVersion, DeploymentEntitlement: licensetest.Entitlement(), ID: "lic_xrec_expired",
		Customer: "Acme", Tier: license.TierEnterprise, IssuedAt: expires.Add(-2 * time.Hour), ExpiresAt: expires,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "license.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	lic, err := license.Load(path, [][]byte{pub})
	if err != nil {
		t.Fatal(err)
	}
	if lic.State() != license.StateReadOnly {
		t.Fatalf("fixture license state = %s, want read_only", lic.State())
	}

	opsKey := mustGenerate(t)
	mgr, evidence := quarantinedManager(t, map[string]crypto.PublicKey{"ops-key": opsKey.Public()})
	opts, err := reconcileapi.NewAPIOptionsFactory(nil, nil, mgr)(editionseam.LicensedAPIOptionsDeps{})
	if err != nil {
		t.Fatal(err)
	}
	operator := authz.Role{Name: "operator", Permissions: []authz.Permission{authz.CertsRead, authz.PolicyWrite}}
	opts = append(opts, coreapi.WithLicense(lic), coreapi.WithRoles(operator),
		coreapi.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) {
			return authz.Principal{TenantID: quarantineTenant, Subject: "operator", Grants: []authz.Grant{
				{Role: operator, Scope: authz.Scope{TenantID: quarantineTenant}},
			}}, nil
		}))
	cs := quarantineStore(t)
	srv := coreapi.New(cs, orchestrator.NewIdempotency(cs), nil, opts...)
	res := serve(srv, nil, http.MethodPost, "/api/v1/reconcile/quarantines/release", "expired-release-1",
		signOverride(t, opsKey, quarantineTenant, evidence.Body.WitnessID))
	if res.Code != http.StatusOK {
		t.Fatalf("release under an expired license: %d %s", res.Code, res.Body)
	}
}

func quarantinedManager(t *testing.T, keys map[string]crypto.PublicKey) (*quarantine.Manager, witness.Evidence) {
	t.Helper()
	mgr := quarantine.NewManager(quarantine.Options{
		Log: &appendLog{}, Idempotency: idem.NewMemory(), Policy: quarantine.ReferencePolicy("vault"), OverrideKeys: keys,
	})
	evidence := violationEvidence(quarantineTenant, "vault")
	if _, err := mgr.ObserveWitness(context.Background(), "enter-"+evidence.Body.WitnessID, evidence); err != nil {
		t.Fatalf("ObserveWitness: %v", err)
	}
	return mgr, evidence
}

func quarantineAPI(t *testing.T, mgr *quarantine.Manager) (*coreapi.API, func(string) *string) {
	t.Helper()
	cs := quarantineStore(t)
	opts, err := reconcileapi.NewAPIOptionsFactory(nil, nil, mgr)(editionseam.LicensedAPIOptionsDeps{})
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]authz.Role{
		"reader":   {Name: "reader", Permissions: []authz.Permission{authz.CertsRead}},
		"operator": {Name: "operator", Permissions: []authz.Permission{authz.CertsRead, authz.PolicyWrite}},
	}
	current := new(string)
	opts = append(opts, coreapi.WithRoles(roles["reader"], roles["operator"]),
		coreapi.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) {
			role := roles[*current]
			return authz.Principal{TenantID: quarantineTenant, Subject: *current, Grants: []authz.Grant{
				{Role: role, Scope: authz.Scope{TenantID: quarantineTenant}},
			}}, nil
		}))
	srv := coreapi.New(cs, orchestrator.NewIdempotency(cs), nil, opts...)
	return srv, func(name string) *string { *current = name; return current }
}

func serve(srv *coreapi.API, _ *string, method, path, idempotencyKey string, body any) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	return res
}

func mustGenerate(t *testing.T) crypto.Signer {
	t.Helper()
	signer, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// signOverride signs an override with signer while presenting the configured
// key id, so a different signer is a forgery under that id.
func signOverride(t *testing.T, signer crypto.Signer, tenantID, witnessID string) quarantine.OperatorOverride {
	t.Helper()
	o := quarantine.OperatorOverride{
		TenantID: tenantID, AuthorityID: "vault", WitnessID: witnessID,
		JustificationRef: "INC-54", OperatorID: "ops-1", KeyID: "ops-key",
		Algorithm: signer.Algorithm(), PublicKeyDER: signer.Public().DER,
		SignedAt: time.Now().Unix(), ReleaseReasonText: "authorities reviewed by hand",
	}
	payload, err := o.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if o.Signature, err = signer.Sign(payload, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	return o
}

func violationEvidence(tenantID, authorityID string) witness.Evidence {
	body := witness.Body{
		RoundID: "round-1", TenantID: tenantID, SpecVersion: canon.SpecVersionV1,
		DigestRefs: []witness.DigestRef{
			{AuthorityID: authorityID, DigestHash: []byte{1}},
			{AuthorityID: "kms", DigestHash: []byte{2}},
		},
		Entries: []witness.Entry{{
			Class: witness.ClassPolicyViolation,
			Policy: &witness.PolicyEvidence{
				AuthorityID: authorityID, RuleID: "issuer-profile-active", PolicySetHash: []byte{3},
				RecordKey: canon.RecordKey{TenantID: tenantID, RecordType: canon.RecordTypeX509Certificate, StableID: "cert-a"},
			},
		}},
		GeneratedAt: time.Now().Add(-time.Minute).Unix(),
	}
	body.WitnessID = hex.EncodeToString(body.WitnessHash())
	return witness.Evidence{Body: body, Signatures: []witness.WitnessSignature{{
		WitnessID: body.WitnessID, AuthorityID: authorityID, ContentHash: body.WitnessHash(),
		KeyID: "test-witness-key", PublicKeyDER: []byte{1}, Signature: []byte{2}, SignedAt: body.GeneratedAt,
	}}}
}

type appendLog struct {
	mu     sync.Mutex
	events []eventspec.Event
}

func (l *appendLog) Append(_ context.Context, ev eventspec.Event) (eventspec.Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("event-%d", len(l.events)+1)
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	if ev.SchemaVersion == 0 {
		ev.SchemaVersion = eventspec.DefaultSchemaVersion
	}
	l.events = append(l.events, ev)
	return ev, nil
}

// The served mutation path records responses in PostgreSQL, so these tests
// start one embedded server on first use; tests that need none never start it.
var (
	pgOnce sync.Once
	pgDSN  string
	pgErr  error
	pgStop func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	if pgStop != nil {
		pgStop()
	}
	os.Exit(code)
}

func quarantineStore(t *testing.T) *corestore.Store {
	t.Helper()
	pgOnce.Do(func() {
		dir, err := os.MkdirTemp("", "trstctl-reconcile-api-pg")
		if err != nil {
			pgErr = err
			return
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			pgErr = err
			return
		}
		p := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		if p <= 0 || p > math.MaxUint16 {
			pgErr = fmt.Errorf("port %d out of range", p)
			return
		}
		pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
			Version(embeddedpostgres.V16).Port(uint32(p)).
			RuntimePath(dir + "/rt").DataPath(dir + "/data").BinariesPath(dir + "/bin").
			Logger(io.Discard).StartTimeout(60 * time.Second))
		if pgErr = pg.Start(); pgErr != nil {
			_ = os.RemoveAll(dir)
			return
		}
		pgStop = func() { _ = pg.Stop(); _ = os.RemoveAll(dir) }
		pgDSN = fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres", p)
	})
	if pgErr != nil {
		t.Fatalf("embedded postgres: %v", pgErr)
	}
	ctx := context.Background()
	cs, err := corestore.Open(ctx, pgDSN)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(cs.Close)
	if err := cs.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return cs
}

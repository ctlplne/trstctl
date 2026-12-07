// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// stagedAppendDeadline is how long a producer may take before it counts as a
// self-deadlock. A healthy call here takes well under a second; the stall it
// guards against ends only at the 60 s datastore deadline.
const stagedAppendDeadline = 15 * time.Second

// answersWithinStagedDeadline runs call and fails the test, instead of letting
// it wait out the datastore deadline, when it does not return in time.
//
// The served binary stages every ordinary core event in the producer's tenant
// transaction before publishing it, and the served-test harness does the same
// by default. A producer that holds a row or advisory lock in a plain
// transaction and appends with a context that is not bound to that transaction
// (store.WithTenantEvent) makes the staging projection run on a second
// session, which waits on the first session's lock.
func answersWithinStagedDeadline(t *testing.T, what string, call func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
	case <-time.After(stagedAppendDeadline):
		t.Fatalf("%s did not answer within %s: its event append waits on a lock its own transaction holds", what, stagedAppendDeadline)
	}
}

// The execute path of an authority re-key holds the predecessor's row FOR
// UPDATE and then appends the rotation event, whose projection updates that
// same row.
func TestServedStagedAppendRekeyExecuteDoesNotStall(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.CARolloverDraftBandMonths = 12 })
	scopes := []string{"issuers:write", "issuers:read", "certs:issue"}
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "staged-rekey-operator", scopes)
	approver := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "staged-rekey-approver", scopes)
	near := createRolloverRoot(t, h, operator, approver, "staged rekey root", 200*24*time.Hour)
	if drafted, err := h.srv.RunCARolloverDraftsOnce(t.Context()); err != nil || drafted != 1 {
		t.Fatalf("rollover drafts = %d, %v; want one", drafted, err)
	}
	draft := listRolloverAuthorities(t, h, operator)[near.ID].RolloverDraft
	if draft == nil {
		t.Fatal("no rollover draft")
	}
	approveCACeremony(t, h, approver, draft.CeremonyID, 1, "staged-rekey-approval-1")
	approveCACeremony(t, h, operator, draft.CeremonyID, 2, "staged-rekey-approval-2")
	var code int
	var raw []byte
	answersWithinStagedDeadline(t, "re-key execute", func() {
		code, raw = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+near.ID+"/rekey", operator, "staged-rekey-execute", map[string]any{
			"ceremony_id": draft.CeremonyID, "ttl_seconds": draft.TTLSeconds, "reason": draft.Reason,
		})
	})
	if code != http.StatusCreated {
		t.Fatalf("re-key execute = %d %s", code, raw)
	}
}

// Signing under a standing approval reads the approval row FOR SHARE and then
// appends the signed event, whose projection updates that row.
func TestServedStagedAppendStandingApprovalSignDoesNotStall(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	scopes := []string{"issuers:write", "issuers:read"}
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "sa-operator", scopes)
	custodianA := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "sa-custodian-a", scopes)
	custodianB := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "sa-custodian-b", scopes)
	spireToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "sa-spire", scopes)
	rootSpec := map[string]any{"common_name": "sa root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"signature_algorithm": "ecdsa-p256"}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "sa-root-ceremony")
	approveCACeremony(t, h, custodianA, rootCeremony.ID, 1, "sa-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "sa-root-create")

	caSpec := map[string]any{"common_name": "SPIRE Server CA", "max_path_len": 0, "ttl_seconds": 3600, "signature_algorithm": "ecdsa-p256"}
	grant := map[string]any{"principal": "sa-spire", "trust_domain": "sa.test", "valid_for_seconds": 86400, "spec": caSpec}
	body := map[string]any{"operation": "grant_upstream_standing_approval", "authority_id": root.ID, "threshold": 2}
	for k, v := range grant {
		body[k] = v
	}
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, "sa-grant-ceremony", body)
	var ceremony servedCACeremony
	if code != http.StatusCreated || json.Unmarshal(raw, &ceremony) != nil || ceremony.ID == "" {
		t.Fatalf("open the grant ceremony = %d %s", code, raw)
	}
	approveCACeremony(t, h, custodianA, ceremony.ID, 1, "sa-grant-approval-a")
	approveCACeremony(t, h, custodianB, ceremony.ID, 2, "sa-grant-approval-b")
	grantBody := map[string]any{"ceremony_id": ceremony.ID}
	for k, v := range grant {
		grantBody[k] = v
	}
	answersWithinStagedDeadline(t, "standing approval grant", func() {
		code, raw = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/upstream-standing-approvals", operator, "sa-grant", grantBody)
	})
	if code != http.StatusCreated {
		t.Fatalf("grant = %d %s", code, raw)
	}

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "SPIRE Server CA", URIs: []string{"spiffe://sa.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	signBody := map[string]any{
		"csr_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
		"spec":    map[string]any{"common_name": "SPIRE Server CA", "max_path_len": 0, "ttl_seconds": 3600, "signature_algorithm": "ecdsa-p256"},
	}
	answersWithinStagedDeadline(t, "signing under a standing approval", func() {
		code, raw = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", spireToken, "sa-sign", signBody)
	})
	if code < 200 || code > 299 || !bytes.Contains(raw, []byte("certificate_pem")) {
		t.Fatalf("sign under the standing approval = %d %s", code, raw)
	}
}

// A machine login holds the auth method's admission and then appends the
// session event, whose projection touches the same method.
func TestServedStagedAppendMachineLoginDoesNotStall(t *testing.T) {
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	jwk, err := crypto.PublicJWK(signer.Public(), "ci-key")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(crypto.JWKS{Keys: []crypto.JWK{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	methods, err := machineAuthMethodsFromConfig([]config.MachineAuthMethod{{
		Name: "oidc", TenantID: servedTestTenant, Issuer: "https://ci.example.test", Audience: "trstctl",
		JWKSJSON: string(jwks), Scopes: []string{"secrets:read"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.MachineAuthMethods = withMachineCredentialReplayGuard(methods, d.Store)
	})
	token, err := crypto.SignJWT(signer, "ci-key", map[string]any{
		"iss": "https://ci.example.test", "aud": "trstctl", "sub": "repo:staged:ref:main",
		"exp": time.Now().Add(10 * time.Minute).Unix(), "iat": time.Now().Unix(), "jti": "staged-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	var status int
	var out string
	answersWithinStagedDeadline(t, "machine login", func() {
		body, _ := json.Marshal(map[string]any{"method": "oidc", "credential": token})
		req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/api/v1/secrets/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Tenant-ID", h.tenant)
		req.Header.Set("Idempotency-Key", "staged-login-1")
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			status, out = -1, err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		status, out = resp.StatusCode, buf.String()
	})
	if status != http.StatusOK || !strings.Contains(out, "repo:staged:ref:main") {
		t.Fatalf("machine login = %d %s", status, out)
	}
}

// Queueing a rollback with its receipt takes the outbox claim in one
// transaction and appends the queued receipt event in it.
func TestServedStagedAppendRollbackReceiptDoesNotStall(t *testing.T) {
	h, _, request := rollbackRevocationFixture(t)
	var (
		queued orchestrator.ConnectorRollbackQueued
		err    error
	)
	answersWithinStagedDeadline(t, "rollback request with receipt", func() {
		queued, _, err = h.srv.orch.RequestConnectorRollbackWithReceipt(t.Context(), h.tenant, request, store.ConnectorDeliveryReceipt{
			Target: request.Target, Reason: "staged append", Detail: "queued", RollbackRef: "restore previous", IdempotencyKey: "staged-rollback-1",
		})
	})
	if err != nil || !queued.Queued {
		t.Fatalf("rollback with receipt: queued=%+v err=%v", queued, err)
	}
}

// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/app"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/azurekv"
	"trstctl.com/trstctl/internal/connector/azurekv/azurekvtest"
	"trstctl.com/trstctl/internal/connector/gcpcm"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

type fixedTenantDomainStore struct{ domain store.TenantKeyDomain }

func (s fixedTenantDomainStore) WithTenantKeyDomainShared(_ context.Context, tenantID string, fn func(*store.TenantKeyDomain) error) error {
	if tenantID != s.domain.TenantID {
		return fn(nil)
	}
	domain := s.domain
	domain.WrappedDomainKEK = append([]byte(nil), s.domain.WrappedDomainKEK...)
	return fn(&domain)
}

type passthroughKeyWrapper struct{}

func (passthroughKeyWrapper) WrapDEK(value []byte) ([]byte, error) {
	return append([]byte(nil), value...), nil
}

func (passthroughKeyWrapper) UnwrapDEK(value []byte) ([]byte, error) {
	return append([]byte(nil), value...), nil
}

type unreachableDomainRegistry struct{}

func (unreachableDomainRegistry) OpenDomainKEK(context.Context, tenantseal.WrapperRef, []byte, []byte) (tenantseal.TransientDomainKEK, error) {
	return nil, errors.New("test domain registry must not be reached")
}

type recordingLicensedOutboxHandler struct {
	tenants []string
}

func (h *recordingLicensedOutboxHandler) DeliverLicensed(_ context.Context, m orchestrator.Message) (bool, error) {
	h.tenants = append(h.tenants, m.TenantID)
	return true, nil
}

func TestIssuanceDispatcherRenewalMintsSuccessorAndSupersedesPredecessor(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()

	owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "renewal-owner", "")
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	ident, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "renew.served.test", OwnerID: owner.ID,
	})
	if err != nil {
		t.Fatalf("create identity: %v", err)
	}

	if err := h.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateIssued, "initial issue"); err != nil {
		t.Fatalf("transition to issued: %v", err)
	}
	dispatchOutbox(t, h, 1)

	certs := dispatcherCertificates(t, h)
	if len(certs) != 1 {
		t.Fatalf("after initial issue certificates = %d, want 1", len(certs))
	}
	old := certs[0]
	if old.Status != "active" {
		t.Fatalf("initial cert status = %q, want active", old.Status)
	}

	if err := h.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateDeployed, "deployed"); err != nil {
		t.Fatalf("transition to deployed: %v", err)
	}
	dispatchOutbox(t, h, 1) // connector.deploy is explicitly acknowledged when no plugin owns it.

	forgedSchedulerReason := lifecycleARIRenewalReasonPrefix + "2026-01-01T00:00:00Z..2026-01-02T00:00:00Z"
	if err := h.orch.TransitionWithIdempotency(ctx, h.tenant, ident.ID, orchestrator.StateRenewing, forgedSchedulerReason, "forged-manual-renewal"); err != nil {
		t.Fatalf("transition to renewing: %v", err)
	}
	renew := pendingOutboxByDestination(t, h, "ca.renew")
	msg := orchestrator.Message{
		TenantID: h.tenant, Destination: renew.Destination,
		Payload: renew.Payload, IdempotencyKey: renew.IdempotencyKey,
	}

	dispatchOutbox(t, h, 1)
	if err := h.handler.Deliver(ctx, msg); err != nil {
		t.Fatalf("idempotent ca.renew redelivery: %v", err)
	}

	certs = dispatcherCertificates(t, h)
	if len(certs) != 2 {
		t.Fatalf("after renewal certificates = %d, want exactly 2 (predecessor + successor)", len(certs))
	}
	var gotOld, successor store.Certificate
	for _, c := range certs {
		if c.ID == old.ID {
			gotOld = c
		}
		if c.ReplacesID != nil && *c.ReplacesID == old.ID {
			successor = c
		}
	}
	if gotOld.ID == "" {
		t.Fatal("predecessor certificate disappeared from inventory")
	}
	if gotOld.Status != "superseded" || gotOld.RenewedAt == nil {
		t.Fatalf("predecessor status=%q renewed_at=%v, want superseded with renewal timestamp", gotOld.Status, gotOld.RenewedAt)
	}
	if successor.ID == "" {
		t.Fatal("renewal did not record a successor linked with replaces_id")
	}
	if successor.Status != "active" {
		t.Fatalf("successor status = %q, want active", successor.Status)
	}
	if successor.Serial == "" || successor.Serial == old.Serial {
		t.Fatalf("successor serial = %q, predecessor serial = %q; renewal must mint a distinct cert", successor.Serial, old.Serial)
	}
	if _, found, err := h.store.LookupIssuedCert(ctx, h.tenant, IssuingCAID(), successor.Serial); err != nil {
		t.Fatalf("lookup successor issued-cert row: %v", err)
	} else if !found {
		t.Fatal("successor serial was not bridged into ca_issued_certs for OCSP/CRL")
	}
	state, err := h.orch.State(ctx, h.tenant, ident.ID)
	if err != nil {
		t.Fatalf("identity state: %v", err)
	}
	if state != orchestrator.StateDeployed {
		t.Fatalf("identity state after renewal = %q, want deployed", state)
	}
	runs, err := h.store.ListRotationRunsPage(ctx, h.tenant, ident.ID, store.ZeroUUID, 20)
	if err != nil {
		t.Fatalf("list rotation evidence: %v", err)
	}
	if len(runs) != 1 || runs[0].Trigger != "manual" {
		t.Fatalf("manual renewal with scheduler-shaped prose was misclassified: %+v", runs)
	}

	reused, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: ident.Name, OwnerID: owner.ID,
	})
	if err != nil {
		t.Fatalf("create later identity with reused owner/name: %v", err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, updateErr := tx.Exec(ctx,
			`UPDATE identities
			    SET status = 'deployed', created_at = now() + interval '1 minute'
			  WHERE tenant_id = $1 AND id = $2`,
			h.tenant, reused.ID)
		return updateErr
	}); err != nil {
		t.Fatalf("mark later reused-name identity deployed: %v", err)
	}
	postureRows, err := h.store.ListACMEARIPosturePage(ctx, h.tenant, store.ZeroUUID, 100)
	if err != nil {
		t.Fatalf("list ARI posture rows after identity name reuse: %v", err)
	}
	var predecessorPosture store.ACMEARIPostureRow
	for _, row := range postureRows {
		if row.CertificateID == old.ID {
			predecessorPosture = row
			break
		}
	}
	if predecessorPosture.CertificateID == "" ||
		predecessorPosture.IdentityID != ident.ID ||
		predecessorPosture.RotationRunID != runs[0].ID {
		t.Fatalf("name reuse detached durable predecessor evidence: %+v", predecessorPosture)
	}
	const historicalARIRunID = "44444444-4444-4444-8444-444444444444"
	historicalAt := runs[0].CreatedAt.Add(-time.Minute)
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyRotationRunRecordedTx(ctx, tx, store.RotationRun{
			ID:                     historicalARIRunID,
			TenantID:               h.tenant,
			IdentityID:             ident.ID,
			Status:                 "succeeded",
			Trigger:                "scheduler",
			Reason:                 lifecycleARIRenewalReasonPrefix + "2025-12-01T00:00:00Z..2025-12-02T00:00:00Z",
			PredecessorFingerprint: old.Fingerprint,
			SuccessorFingerprint:   successor.Fingerprint,
			IdempotencyKey:         "legacy-scheduler-proof",
			CreatedAt:              historicalAt,
			UpdatedAt:              historicalAt,
		})
	}); err != nil {
		t.Fatalf("seed historical ARI scheduler evidence: %v", err)
	}
	postureRows, err = h.store.ListACMEARIPosturePage(ctx, h.tenant, store.ZeroUUID, 100)
	if err != nil {
		t.Fatalf("list ARI posture after later manual run: %v", err)
	}
	predecessorPosture = store.ACMEARIPostureRow{}
	for _, row := range postureRows {
		if row.CertificateID == old.ID {
			predecessorPosture = row
			break
		}
	}
	if predecessorPosture.RotationRunID != historicalARIRunID ||
		predecessorPosture.RotationRunTrigger != "scheduler" {
		t.Fatalf("later manual run erased durable ARI consumption evidence: %+v", predecessorPosture)
	}

	baseIssue := h.handler.issue
	h.handler.issue = func(context.Context, []byte, time.Duration, crypto.LeafProfile) (crypto.IssuedLeaf, error) {
		return crypto.IssuedLeaf{}, errors.New("forced pre-mint renewal failure")
	}
	if err := h.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateRenewing, "operator renewal expected to fail"); err != nil {
		t.Fatalf("transition successor to failing renewal: %v", err)
	}
	failedRenew := pendingOutboxByDestination(t, h, "ca.renew")
	failedMessage := orchestrator.Message{
		TenantID: h.tenant, Destination: failedRenew.Destination,
		Payload: failedRenew.Payload, IdempotencyKey: failedRenew.IdempotencyKey,
	}
	if err := h.handler.Deliver(ctx, failedMessage); err == nil || !strings.Contains(err.Error(), "forced pre-mint renewal failure") {
		t.Fatalf("failing renewal error = %v, want forced pre-mint failure", err)
	}
	h.handler.issue = baseIssue

	runs, err = h.store.ListRotationRunsPage(ctx, h.tenant, ident.ID, store.ZeroUUID, 20)
	if err != nil {
		t.Fatalf("list failed rotation evidence: %v", err)
	}
	var failedRun store.RotationRun
	for _, run := range runs {
		if run.Status == "failed" {
			failedRun = run
			break
		}
	}
	if failedRun.ID == "" || failedRun.PredecessorFingerprint != successor.Fingerprint {
		t.Fatalf("pre-mint failure lost predecessor linkage: %+v", failedRun)
	}
	postureRows, err = h.store.ListACMEARIPosturePage(ctx, h.tenant, store.ZeroUUID, 100)
	if err != nil {
		t.Fatalf("list ARI posture after failed renewal: %v", err)
	}
	var failedPosture store.ACMEARIPostureRow
	for _, row := range postureRows {
		if row.CertificateID == successor.ID {
			failedPosture = row
			break
		}
	}
	if failedPosture.CertificateID == "" ||
		failedPosture.RotationRunID != failedRun.ID ||
		failedPosture.RotationRunStatus != "failed" {
		t.Fatalf("failed renewal is invisible from ARI posture: %+v", failedPosture)
	}
}

func TestIssuanceDispatcherRecoversRecordedCertificateBeforeRetryingSigner(t *testing.T) {
	for _, gap := range []string{"projection rollback", "side effects committed"} {
		t.Run(gap, func(t *testing.T) {
			h := newIssuanceDispatcherHarness(t)
			ctx := context.Background()

			baseIssue := h.handler.issue
			signCalls := 0
			h.handler.issue = func(ctx context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) (crypto.IssuedLeaf, error) {
				signCalls++
				return baseIssue(ctx, csrDER, ttl, leafProfile)
			}

			owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "correct-001-owner", "")
			if err != nil {
				t.Fatalf("create owner: %v", err)
			}
			ident, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
				Kind: store.KindX509Certificate, Name: "correct-001.served.test", OwnerID: owner.ID,
			})
			if err != nil {
				t.Fatalf("create identity: %v", err)
			}
			if err := h.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateIssued, "issue with crash gap"); err != nil {
				t.Fatalf("transition to issued: %v", err)
			}
			issue := pendingOutboxByDestination(t, h, "ca.issue")
			msg := orchestrator.Message{
				TenantID: h.tenant, Destination: issue.Destination,
				Payload: issue.Payload, IdempotencyKey: issue.IdempotencyKey,
			}

			idemKey := "issue:" + msg.IdempotencyKey
			checkGap := prepareCertificateRecoveryGap(t, h, idemKey, gap, &h.handler.afterIssueSideEffects)
			firstErr := h.handler.Deliver(ctx, msg)
			checkGap(firstErr)
			if err := h.handler.Deliver(ctx, msg); err != nil {
				t.Fatalf("retry delivery: %v", err)
			}
			if signCalls != 1 {
				t.Fatalf("signer calls = %d, want 1; retry must recover recorded certificate before signing", signCalls)
			}
			certs, err := h.store.ListCertificatesByIssuanceIdempotencyKey(ctx, h.tenant, idemKey)
			if err != nil {
				t.Fatalf("list recovered certificates: %v", err)
			}
			if len(certs) != 1 {
				t.Fatalf("recovered certificates = %d, want 1", len(certs))
			}
			if certs[0].IssuanceIdempotencyKey != idemKey {
				t.Fatalf("issuance idempotency key = %q, want %q", certs[0].IssuanceIdempotencyKey, idemKey)
			}
			if len(certs[0].CertificateDER) == 0 {
				t.Fatal("recovered certificate has no DER; protocol retries could not return the original certificate")
			}
			if _, found, err := h.store.LookupIssuedCert(ctx, h.tenant, IssuingCAID(), certs[0].Serial); err != nil {
				t.Fatalf("lookup recovered issued-cert row: %v", err)
			} else if !found {
				t.Fatal("recovered certificate serial was not projected into ca_issued_certs")
			}
		})
	}
}

func TestIssuanceDispatcherFailsUnsupportedFirstPartyDestination(t *testing.T) {
	d := &issuanceDispatcher{}
	for _, destination := range []string{"ca.rotate", "connector.unimplemented", "future.vendor.command"} {
		err := d.Deliver(context.Background(), orchestrator.Message{Destination: destination})
		if err == nil || !strings.Contains(err.Error(), "unsupported first-party outbox destination") {
			t.Fatalf("unsupported %s destination error = %v, want fail-closed error", destination, err)
		}
	}
	for _, destination := range []string{"notification.expiry", "transparency.rekor", "managedkey.command"} {
		if err := d.Deliver(context.Background(), orchestrator.Message{Destination: destination}); err == nil {
			t.Fatalf("missing handler for %s silently acknowledged the row", destination)
		}
	}
}

func TestIssuanceDispatcherTenantCryptoFenceBlocksSealedTenantWorkerButServesNeighbor(t *testing.T) {
	const (
		sealedTenant   = "11111111-1111-1111-1111-111111111111"
		neighborTenant = "22222222-2222-2222-2222-222222222222"
	)
	access, err := tenantseal.NewAccess(fixedTenantDomainStore{domain: store.TenantKeyDomain{
		TenantID: sealedTenant, DomainID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Generation: 1,
		ProtectionMode: store.TenantKeyProtectionTenantDomain, State: store.TenantKeyDomainStateSealed,
		WrapperKind: tenantseal.WrapperKindLocalFile, WrapperID: "operator-a", WrappedDomainKEK: []byte("wrapped"),
	}}, passthroughKeyWrapper{}, unreachableDomainRegistry{})
	if err != nil {
		t.Fatal(err)
	}
	licensed := &recordingLicensedOutboxHandler{}
	dispatcher := &issuanceDispatcher{
		tenantCrypto: access,
		licensed:     licensed,
	}

	err = dispatcher.Deliver(context.Background(), orchestrator.Message{
		TenantID: sealedTenant, Destination: "licensed.test",
	})
	if !orchestrator.IsDeliveryDeferred(err) {
		t.Fatalf("sealed tenant delivery error = %v, want retry-budget-neutral deferral", err)
	}
	if status, ok := tenantseal.StatusOf(err); !ok || status != tenantseal.StatusSealed {
		t.Fatalf("sealed tenant delivery status = (%q, %t), want (%q, true)", status, ok, tenantseal.StatusSealed)
	}
	if len(licensed.tenants) != 0 {
		t.Fatalf("sealed tenant reached external worker handler: %v", licensed.tenants)
	}

	if err := dispatcher.Deliver(context.Background(), orchestrator.Message{
		TenantID: neighborTenant, Destination: "licensed.test",
	}); err != nil {
		t.Fatalf("neighbor tenant delivery: %v", err)
	}
	if len(licensed.tenants) != 1 || licensed.tenants[0] != neighborTenant {
		t.Fatalf("external worker tenants = %v, want only %s", licensed.tenants, neighborTenant)
	}
}

func TestProtocolIssuerTenantCryptoFenceRefusesSealedTenantBeforeSigner(t *testing.T) {
	const sealedTenant = "11111111-1111-1111-1111-111111111111"
	access, err := tenantseal.NewAccess(fixedTenantDomainStore{domain: store.TenantKeyDomain{
		TenantID: sealedTenant, DomainID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Generation: 1,
		ProtectionMode: store.TenantKeyProtectionTenantDomain, State: store.TenantKeyDomainStateSealed,
		WrapperKind: tenantseal.WrapperKindLocalFile, WrapperID: "operator-a", WrappedDomainKEK: []byte("wrapped"),
	}}, passthroughKeyWrapper{}, unreachableDomainRegistry{})
	if err != nil {
		t.Fatal(err)
	}
	signerCalls := 0
	issuer := &protocolIssuer{
		tenantCrypto: access,
		issue: func(context.Context, []byte, time.Duration, crypto.LeafProfile) ([]byte, error) {
			signerCalls++
			return nil, errors.New("test signer must not be reached")
		},
	}
	_, err = issuer.IssueProtocolLeaf(context.Background(), sealedTenant, "acme", "sealed-protocol", []byte("csr-not-parsed"), time.Minute)
	if status, ok := tenantseal.StatusOf(err); !ok || status != tenantseal.StatusSealed {
		t.Fatalf("sealed protocol issuance status = (%q, %t), want (%q, true): %v", status, ok, tenantseal.StatusSealed, err)
	}
	if signerCalls != 0 {
		t.Fatalf("sealed protocol issuance reached signer %d times", signerCalls)
	}
}

func TestIssuanceDispatcherMissingFirstPartyHandlersLeaveOutboxRowsPending(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	destinations := []string{"notification.expiry", "transparency.rekor", "managedkey.command"}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		for i, destination := range destinations {
			if _, err := h.outbox.Enqueue(ctx, tx, orchestrator.Entry{
				TenantID: h.tenant, Destination: destination,
				IdempotencyKey: fmt.Sprintf("missing-handler-%d", i), Payload: []byte(`{}`),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("enqueue first-party rows: %v", err)
	}
	if n, err := h.outbox.Dispatch(ctx, h.handler); err != nil || n != len(destinations) {
		t.Fatalf("Dispatch = (%d, %v), want (%d, nil)", n, err, len(destinations))
	}
	pending, err := h.outbox.Pending(ctx, h.tenant)
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	got := make(map[string]orchestrator.Record, len(pending))
	for _, row := range pending {
		got[row.Destination] = row
	}
	for _, destination := range destinations {
		row, ok := got[destination]
		if !ok {
			t.Errorf("%s row was acknowledged despite its missing handler", destination)
			continue
		}
		if row.Status != "pending" || row.Attempts != 1 || row.LastError == "" {
			t.Errorf("%s row = %+v, want pending attempt with visible error", destination, row)
		}
	}
}

type connectorReplayProbe struct {
	mu     sync.Mutex
	name   string
	calls  int
	deploy func(call int) error
}

func (p *connectorReplayProbe) Name() string { return p.name }

func (p *connectorReplayProbe) Capabilities() pluginhost.Grant { return pluginhost.NewGrant() }

func (p *connectorReplayProbe) Deploy(context.Context, connector.Sandbox, connector.Deployment) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.deploy != nil {
		return p.deploy(p.calls)
	}
	return nil
}

type connectorPluginProbe struct {
	owned  map[string]bool
	calls  int
	deploy func(call int) (bool, error)
}

type gcpcmAmbiguousReceiverOps struct {
	patches int
	reads   int
	applied string
}

func (o *gcpcmAmbiguousReceiverOps) Send(string, []byte) error {
	return errors.New("unexpected raw send")
}

func (o *gcpcmAmbiguousReceiverOps) WriteFile(string, []byte) error {
	return errors.New("unexpected file write")
}

func (o *gcpcmAmbiguousReceiverOps) Exec(string, []string) error {
	return errors.New("unexpected process execution")
}

func (o *gcpcmAmbiguousReceiverOps) Request(req *http.Request) (*http.Response, error) {
	switch req.Method {
	case http.MethodPatch:
		var update struct {
			SelfManaged struct {
				PEMCertificate string `json:"pemCertificate"`
			} `json:"selfManaged"`
		}
		if err := json.NewDecoder(req.Body).Decode(&update); err != nil {
			return nil, err
		}
		o.patches++
		o.applied = update.SelfManaged.PEMCertificate
		return nil, errors.New("receiver applied PATCH but response was lost")
	case http.MethodGet:
		o.reads++
		body, err := json.Marshal(map[string]string{"pemCertificate": o.applied})
		if err != nil {
			return nil, err
		}
		return &http.Response{Request: req, StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}, nil
	default:
		return nil, fmt.Errorf("unexpected GCP request %s %s", req.Method, req.URL)
	}
}

func (p *connectorPluginProbe) Has(name string) bool { return p != nil && p.owned[name] }

func (p *connectorPluginProbe) Deploy(context.Context, string, connector.DeployPayload) (bool, error) {
	p.calls++
	if p.deploy != nil {
		return p.deploy(p.calls)
	}
	return true, nil
}

func connectorDeployTestMessage(t *testing.T, connectorName, key string) orchestrator.Message {
	t.Helper()
	payload, err := connector.EncodeDeploy(connectorName, connector.NewDeployment(
		"edge/test", []byte("test certificate"), []byte("test private key"),
	))
	if err != nil {
		t.Fatalf("EncodeDeploy: %v", err)
	}
	return orchestrator.Message{
		ID: 41, TenantID: "11111111-1111-1111-1111-111111111111",
		Destination: "connector.deploy", IdempotencyKey: key, Payload: payload, Attempts: 1,
	}
}

func TestConnectorReplaySafetyControlsAmbiguousFailureRetry(t *testing.T) {
	ambiguous := errors.New("receiver response was lost after mutation")
	t.Run("unsafe receiver is never replayed", func(t *testing.T) {
		probe := &connectorReplayProbe{name: "unsafe", deploy: func(int) error { return ambiguous }}
		registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
		registry.Register(probe)
		d := &issuanceDispatcher{idem: orchestrator.NewMemoryIdempotency(), connectorRegistry: registry}
		message := connectorDeployTestMessage(t, probe.name, "unsafe-crash")

		if err := d.Deliver(context.Background(), message); !errors.Is(err, orchestrator.ErrEffectIndeterminate) {
			t.Fatalf("first ambiguous failure = %v, want ErrEffectIndeterminate", err)
		}
		if err := d.Deliver(context.Background(), message); !errors.Is(err, orchestrator.ErrEffectIndeterminate) {
			t.Fatalf("unsafe retry = %v, want ErrEffectIndeterminate", err)
		}
		if probe.calls != 1 {
			t.Fatalf("unsafe receiver calls = %d, want 1", probe.calls)
		}
	})

	t.Run("reconciled receiver may retry", func(t *testing.T) {
		probe := &connectorReplayProbe{name: "safe", deploy: func(call int) error {
			if call == 1 {
				return ambiguous
			}
			return nil
		}}
		registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
		registry.RegisterWithReplaySafety(probe, connector.ReplaySafetyReconciled)
		d := &issuanceDispatcher{idem: orchestrator.NewMemoryIdempotency(), connectorRegistry: registry}
		message := connectorDeployTestMessage(t, probe.name, "safe-crash")

		if err := d.Deliver(context.Background(), message); !errors.Is(err, ambiguous) {
			t.Fatalf("first replay-safe failure = %v, want receiver error", err)
		}
		if err := d.Deliver(context.Background(), message); err != nil {
			t.Fatalf("replay-safe retry: %v", err)
		}
		if probe.calls != 2 {
			t.Fatalf("replay-safe receiver calls = %d, want 2", probe.calls)
		}
	})
}

// An update whose answer was lost is never sent again blindly: the next attempt
// reads what the store holds, finds the certificate applied, and reports the
// delivery instead of leaving it uncertain for good.
func TestGCPConnectorAmbiguousAppliedPatchIsNeverBlindlyRetried(t *testing.T) {
	provider := gcpcm.StaticToken([]byte("gcp-replay-token"))
	if destroyer, ok := provider.(interface{ Destroy() }); ok {
		t.Cleanup(destroyer.Destroy)
	}
	conn := gcpcm.New("replay-project", "global", provider,
		gcpcm.WithEndpoint("https://gcp-replay.test"), gcpcm.WithPollInterval(0))
	if got := nativeConnectorReplaySafety(conn.Name()); got != connector.ReplaySafetyReconciled {
		t.Fatalf("GCP replay safety = %v, want reconciled", got)
	}

	receiver := &gcpcmAmbiguousReceiverOps{}
	registry := connector.NewRegistry(func(string) connector.Ops { return receiver })
	registry.RegisterWithReplaySafety(conn, nativeConnectorReplaySafety(conn.Name()))
	dispatcher := &issuanceDispatcher{idem: orchestrator.NewMemoryIdempotency(), connectorRegistry: registry}
	message := connectorDeployTestMessage(t, conn.Name(), "gcpcm-applied-crash")

	if err := dispatcher.Deliver(context.Background(), message); err == nil {
		t.Fatal("a delivery whose answer was lost reported success")
	}
	message.Attempts = 2
	if err := dispatcher.Deliver(context.Background(), message); err != nil {
		t.Fatalf("the second attempt did not find the applied certificate: %v", err)
	}
	if receiver.applied == "" || receiver.patches != 1 || receiver.reads != 1 {
		t.Fatalf("GCP receiver applied=%v PATCHes=%d reads=%d, want one applied update found by one read", receiver.applied != "", receiver.patches, receiver.reads)
	}
}

func TestSignedConnectorPluginDefaultsToAtMostOnce(t *testing.T) {
	ambiguous := errors.New("signed plugin returned after an ambiguous receiver mutation")
	plugin := &connectorPluginProbe{
		owned:  map[string]bool{"third-party": true},
		deploy: func(int) (bool, error) { return true, ambiguous },
	}
	d := &issuanceDispatcher{idem: orchestrator.NewMemoryIdempotency(), plugins: plugin}
	message := connectorDeployTestMessage(t, "third-party", "plugin-crash")
	for attempt := 1; attempt <= 2; attempt++ {
		if err := d.Deliver(context.Background(), message); !errors.Is(err, orchestrator.ErrEffectIndeterminate) {
			t.Fatalf("attempt %d = %v, want ErrEffectIndeterminate", attempt, err)
		}
	}
	if plugin.calls != 1 {
		t.Fatalf("signed plugin calls = %d, want 1 without an enforced replay contract", plugin.calls)
	}
}

func TestConnectorDeployRoutingFailuresRemainPendingAndNeverRecordUnrouted(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	plugin := &connectorPluginProbe{
		owned:  map[string]bool{"declined": true},
		deploy: func(int) (bool, error) { return false, nil },
	}
	h.handler.plugins = plugin

	type deployCase struct {
		connector string
		key       string
		reason    string
	}
	cases := []deployCase{
		{connector: "", key: "missing-connector", reason: "missing_connector"},
		{connector: "not-loaded", key: "missing-plugin", reason: "plugin_not_loaded"},
		{connector: "declined", key: "declined-plugin", reason: "plugin_declined"},
	}
	ids := make(map[string]int64, len(cases))
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		for _, tc := range cases {
			message := connectorDeployTestMessage(t, tc.connector, tc.key)
			id, err := h.outbox.Enqueue(ctx, tx, orchestrator.Entry{
				TenantID: h.tenant, Destination: message.Destination,
				IdempotencyKey: tc.key, Payload: message.Payload,
			})
			if err != nil {
				return err
			}
			ids[tc.key] = id
		}
		return nil
	}); err != nil {
		t.Fatalf("enqueue connector routes: %v", err)
	}
	if n, err := h.outbox.Dispatch(ctx, h.handler); err != nil || n != len(cases) {
		t.Fatalf("Dispatch = (%d, %v), want (%d, nil)", n, err, len(cases))
	}
	pending, err := h.outbox.Pending(ctx, h.tenant)
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != len(cases) {
		t.Fatalf("pending connector rows = %d, want %d: %+v", len(pending), len(cases), pending)
	}
	for _, tc := range cases {
		id := ids[tc.key]
		receiptID := evidenceID("connector-delivery", h.tenant, tc.key, id)
		receipt, err := h.store.GetConnectorDeliveryReceipt(ctx, h.tenant, receiptID)
		if err != nil {
			t.Fatalf("GetConnectorDeliveryReceipt(%s): %v", tc.key, err)
		}
		if receipt.Status != "failed" || receipt.Reason != tc.reason {
			t.Errorf("%s receipt = %+v, want failed/%s", tc.key, receipt, tc.reason)
		}
		if receipt.Status == "unrouted" || receipt.Reason == "unrouted" {
			t.Errorf("%s was recorded as an acknowledged unrouted deployment: %+v", tc.key, receipt)
		}
		var holds int
		if err := h.store.SystemPool().QueryRow(ctx, `SELECT cardinality(receiver_pending_ids) FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, id).Scan(&holds); err != nil {
			t.Fatal(err)
		}
		wantHolds := 0
		if tc.connector == "declined" {
			wantHolds = 1
		}
		if holds != wantHolds {
			t.Errorf("%s has %d remote holds, want %d for its actual receiver invocation", tc.key, holds, wantHolds)
		}
	}
}

func TestConnectorFailureReceiptRedactsCredentialEchoFromReceiverError(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	const sentinel = "DO-NOT-PERSIST-PRIVATE-KEY-SENTINEL"
	probe := &connectorReplayProbe{name: "hostile", deploy: func(int) error {
		return fmt.Errorf("upstream echoed credential %s", sentinel)
	}}
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
	registry.Register(probe)
	h.handler.connectorRegistry = registry
	privateKey := []byte("-----BEGIN PRIVATE KEY-----\n" + sentinel + "\n-----END PRIVATE KEY-----")
	payload, err := connector.EncodeDeploy(probe.name, connector.NewDeployment("hostile-target", []byte("hostile-cert"), privateKey))
	if err != nil {
		t.Fatal(err)
	}
	var outboxID int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		outboxID, err = h.outbox.Enqueue(ctx, tx, orchestrator.Entry{
			TenantID: h.tenant, Destination: "connector.deploy",
			IdempotencyKey: "hostile-error", Payload: payload,
		})
		return err
	}); err != nil {
		t.Fatalf("enqueue hostile connector: %v", err)
	}
	if n, err := h.outbox.Dispatch(ctx, h.handler); err != nil || n != 1 {
		t.Fatalf("Dispatch = (%d, %v), want (1, nil)", n, err)
	}
	receiptID := evidenceID("connector-delivery", h.tenant, "hostile-error", outboxID)
	receipt, err := h.store.GetConnectorDeliveryReceipt(ctx, h.tenant, receiptID)
	if err != nil {
		t.Fatalf("GetConnectorDeliveryReceipt: %v", err)
	}
	if receipt.Status != "failed" || receipt.Reason != "native_delivery_failed" ||
		strings.Contains(receipt.Reason, sentinel) || strings.Contains(receipt.Detail, sentinel) {
		t.Fatalf("hostile error leaked into receipt: %+v", receipt)
	}
	found := false
	if err := h.log.Replay(ctx, 0, func(event events.Event) error {
		if event.Type != projections.EventConnectorDeliveryRecorded || !bytes.Contains(event.Data, []byte(receiptID)) {
			return nil
		}
		found = true
		if bytes.Contains(event.Data, []byte(sentinel)) || bytes.Contains(event.Data, privateKey) {
			t.Fatalf("credential echo leaked into connector delivery event: %s", event.Data)
		}
		return nil
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if !found {
		t.Fatal("connector failure did not emit its delivery receipt event")
	}
}

// RC-02: a target configuration the connector refuses is refused before any
// contact, so the receipt names the field instead of a generic failure, and the
// attempt leaves no remote hold.
func TestConnectorRefusedTargetConfigurationNamesTheField(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	registry, err := connectorRegistryFromConfig(config.Connectors{Enabled: []string{"azure-keyvault"}}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.handler.connectorRegistry = registry
	deployment := connector.NewDeployment("web-prod", nativeReplayCert, nativeReplayKey)
	payload, err := json.Marshal(connector.DeployPayload{
		Connector: "azure-keyvault", Target: "web-prod", CertPEM: deployment.CertPEM, KeyPEM: deployment.KeyPEM, Fingerprint: deployment.Fingerprint,
		TargetConfig: json.RawMessage(`{"endpoint":"https://vault.vault.azure.net","bearer_token_ref":"secret://az","allow_insecure_loopback":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	var outboxID int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		outboxID, err = h.outbox.Enqueue(ctx, tx, orchestrator.Entry{
			TenantID: h.tenant, Destination: "connector.deploy", IdempotencyKey: "refused-config", Payload: payload,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := h.outbox.Dispatch(ctx, h.handler); err != nil || n != 1 {
		t.Fatalf("Dispatch = (%d, %v), want (1, nil)", n, err)
	}
	receipt, err := h.store.GetConnectorDeliveryReceipt(ctx, h.tenant, evidenceID("connector-delivery", h.tenant, "refused-config", outboxID))
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Status != "failed" || receipt.Reason != "target_config_refused" || !strings.Contains(receipt.Detail, `"allow_insecure_loopback"`) {
		t.Fatalf("receipt = %+v, want the refused field named", receipt)
	}
	var holds int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT cardinality(receiver_pending_ids) FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, outboxID).Scan(&holds); err != nil || holds != 0 {
		t.Fatalf("a refusal before contact left %d remote holds (%v)", holds, err)
	}
}

// A store that could not be reached for a moment used to end the delivery: the
// at-most-once claim taken before the attempt was kept although nothing had been
// sent, so every later attempt was refused and an issued certificate was never
// installed. The claim is released when the attempt provably contacted nothing,
// the receipt says why, and the next attempt delivers.
func TestConnectorDeliveryRecoversAfterAnUncontactedTarget(t *testing.T) {
	const token = "stand-in-vault-token" // #nosec G101 -- fabricated fixture credential (CWE-798)
	for name, safety := range map[string]connector.ReplaySafety{
		"at-most-once": connector.ReplaySafetyAtMostOnce, "reconciled": connector.ReplaySafetyReconciled,
	} {
		for stop, wantDetail := range map[string]string{"unreachable": "connection refused", "credential": "vault credential is not stored yet"} { // #nosec G101 -- test case names and expected error text; no credential value present (CWE-798)
			t.Run(name+"/"+stop, func(t *testing.T) {
				h := newIssuanceDispatcherHarness(t)
				ctx := context.Background()
				vault := azurekvtest.New(token)
				t.Cleanup(vault.Close)
				var broken atomic.Bool
				broken.Store(true)
				client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					if stop == "unreachable" && broken.Load() {
						return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
					}
					return (&net.Dialer{}).DialContext(ctx, network, address)
				}}}
				registry := connector.NewRegistry(nil)
				if err := registry.RegisterFactoryWithReplaySafety("azure-keyvault", func(context.Context, connector.DeployPayload) (connector.Connector, connector.Ops, func(), error) {
					if stop == "credential" && broken.Load() {
						return nil, nil, nil, errors.New("vault credential is not stored yet")
					}
					return azurekv.New(vault.URL(), azurekv.StaticToken([]byte(token))), connector.NewHTTPOps(client), nil, nil
				}, safety); err != nil {
					t.Fatal(err)
				}
				h.handler.connectorRegistry = registry
				outbox := orchestrator.NewOutbox(h.store,
					orchestrator.WithBackoff(func(int) time.Duration { return 0 }),
					orchestrator.WithRetryJitter(func(time.Duration) time.Duration { return 0 }))
				deployment := connector.NewDeployment("web-prod", nativeReplayCert, nativeReplayKey)
				payload, err := json.Marshal(connector.DeployPayload{Connector: "azure-keyvault", Target: "web-prod",
					CertPEM: deployment.CertPEM, KeyPEM: deployment.KeyPEM, Fingerprint: deployment.Fingerprint})
				if err != nil {
					t.Fatal(err)
				}
				var id int64
				if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
					id, err = outbox.Enqueue(ctx, tx, orchestrator.Entry{
						TenantID: h.tenant, Destination: "connector.deploy", IdempotencyKey: "uncontacted", Payload: payload,
					})
					return err
				}); err != nil {
					t.Fatal(err)
				}
				attempt := func() (string, int, store.ConnectorDeliveryReceipt) {
					t.Helper()
					if _, err := outbox.Dispatch(ctx, h.handler); err != nil {
						t.Fatal(err)
					}
					var status string
					var holds int
					if err := h.store.SystemPool().QueryRow(ctx, `SELECT status, cardinality(receiver_pending_ids) FROM outbox WHERE id=$1`, id).Scan(&status, &holds); err != nil {
						t.Fatal(err)
					}
					receipt, err := h.store.GetConnectorDeliveryReceipt(ctx, h.tenant, evidenceID("connector-delivery", h.tenant, "uncontacted", id))
					if err != nil {
						t.Fatal(err)
					}
					return status, holds, receipt
				}
				status, holds, receipt := attempt()
				if status != "pending" || holds != 0 || receipt.Status != "failed" || receipt.Reason != "target_not_contacted" || !strings.Contains(receipt.Detail, wantDetail) {
					t.Fatalf("first attempt: row %s with %d holds, receipt %s/%s %q", status, holds, receipt.Status, receipt.Reason, receipt.Detail)
				}
				broken.Store(false)
				status, holds, receipt = attempt()
				if status != "delivered" || holds != 0 || receipt.Status != "delivered" || len(vault.Versions("web-prod")) != 1 {
					t.Fatalf("after the target came back: row %s with %d holds, receipt %s/%s %q, %d versions; want one delivery",
						status, holds, receipt.Status, receipt.Reason, receipt.Detail, len(vault.Versions("web-prod")))
				}
			})
		}
	}
}

func TestAtMostOnceConnectorRecoversCrashAfterCommittedDeliveryReceipt(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	probe := &connectorReplayProbe{name: "unsafe-success"}
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewMemoryOps() })
	registry.Register(probe)
	h.handler.connectorRegistry = registry
	h.handler.afterDeploySideEffects = func(context.Context) error {
		return errors.New("crash after connector receipt commit")
	}
	outbox := orchestrator.NewOutbox(h.store,
		orchestrator.WithBackoff(func(int) time.Duration { return 0 }),
		orchestrator.WithRetryJitter(func(time.Duration) time.Duration { return 0 }),
	)
	message := connectorDeployTestMessage(t, probe.name, "receipt-recovery")
	var outboxID int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		var err error
		outboxID, err = outbox.Enqueue(ctx, tx, orchestrator.Entry{
			TenantID: h.tenant, Destination: message.Destination,
			IdempotencyKey: message.IdempotencyKey, Payload: message.Payload,
		})
		return err
	}); err != nil {
		t.Fatalf("enqueue connector: %v", err)
	}
	if n, err := outbox.Dispatch(ctx, h.handler); err != nil || n != 1 {
		t.Fatalf("first Dispatch = (%d, %v), want (1, nil)", n, err)
	}
	if probe.calls != 1 {
		t.Fatalf("receiver calls after crash = %d, want 1", probe.calls)
	}
	receiptID := evidenceID("connector-delivery", h.tenant, message.IdempotencyKey, outboxID)
	if receipt, err := h.store.GetConnectorDeliveryReceipt(ctx, h.tenant, receiptID); err != nil {
		t.Fatalf("delivery receipt did not commit before crash: %v", err)
	} else if receipt.Status != "delivered" {
		t.Fatalf("delivery receipt status = %q, want delivered", receipt.Status)
	}
	if n, err := outbox.Dispatch(ctx, h.handler); err != nil || n != 1 {
		t.Fatalf("recovery Dispatch = (%d, %v), want (1, nil)", n, err)
	}
	if probe.calls != 1 {
		t.Fatalf("receipt recovery repeated unsafe receiver: calls=%d", probe.calls)
	}
	var unresolved int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT cardinality(receiver_pending_ids) FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, outboxID).Scan(&unresolved); err != nil {
		t.Fatal(err)
	}
	if unresolved != 0 {
		t.Fatalf("committed connector receipt left %d unresolved receiver attempts after recovery, want 0", unresolved)
	}
	if pending, err := outbox.Pending(ctx, h.tenant); err != nil {
		t.Fatalf("Pending: %v", err)
	} else if len(pending) != 0 {
		t.Fatalf("reconciled connector row remained pending: %+v", pending)
	}
	terminalEvents := 0
	if err := h.log.Replay(ctx, 0, func(event events.Event) error {
		if event.Type != projections.EventConnectorDeliveryRecorded {
			return nil
		}
		var recorded projections.ConnectorDeliveryRecorded
		if err := json.Unmarshal(event.Data, &recorded); err != nil {
			return err
		}
		if recorded.Status == "delivered" {
			if event.SchemaVersion != projections.ConnectorDeliveryRefSchemaVersion || recorded.ReceiverAttemptID == "" {
				t.Errorf("delivered event lacks versioned invocation evidence: %+v", recorded)
			}
			terminalEvents++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if terminalEvents != 1 {
		t.Fatalf("terminal events=%d, want one original completion", terminalEvents)
	}
	actorCtx := events.ContextWithActor(ctx, events.Actor{Subject: "connector-recovery-fixture", Roles: []string{"admin"}})
	registration, err := orchestrator.ResolveLiveTenantRegistrationAuthority(actorCtx, h.log, h.store, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenantServiceBarrier(actorCtx, h.tenant, func(work context.Context) error {
		_, err := h.orch.OffboardTenant(work, orchestrator.TenantOffboardCommand{TenantID: h.tenant, RegistrationIdentity: registration.EventID})
		return err
	}); err != nil {
		t.Fatalf("recovered completion still blocks tenant deletion: %v", err)
	}
	if _, err := h.store.GetTenant(ctx, h.tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("tenant not erased: %v", err)
	}
}

func TestIssuanceDispatcherServedProfileControlsLeafEKUs(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	storeServerTestProfile(t, h.store, h.tenant, "tls-server", profile.CertificateProfile{
		Name: "tls-server", AllowedEKUs: []string{"serverAuth"}, MaxValidity: profile.Duration(365 * 24 * time.Hour), AllowedProtocols: []string{"api"},
	})

	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "API EKU CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	var issuedEKUs []string
	h.handler.defaultProfile = "tls-server"
	h.handler.issue = func(_ context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) (crypto.IssuedLeaf, error) {
		issued, err := crypto.SignLeafFromCSRWithValidity(caDER, caKey, csrDER, ttl, leafProfile)
		if err != nil {
			return crypto.IssuedLeaf{}, err
		}
		info, err := certinfo.Inspect(issued.DER)
		if err != nil {
			return crypto.IssuedLeaf{}, err
		}
		issuedEKUs = info.ExtKeyUsages
		return issued, nil
	}

	if _, err := h.handler.mintServedLeaf(ctx, h.tenant, "owner-1", "api.eku.test", []string{"api.eku.test"}); err != nil {
		t.Fatalf("mint served leaf: %v", err)
	}
	if !sameStrings(issuedEKUs, []string{"serverAuth"}) {
		t.Fatalf("issued EKUs = %v, want exactly [serverAuth]", issuedEKUs)
	}
}

func TestIssuanceDispatcherUsesCommittedApprovalProfileRevisionAfterLaterUpdate(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	profileName := "approval-pinned-dispatch"
	v1Spec, err := json.Marshal(profile.CertificateProfile{
		Name: profileName, RequiresApproval: true,
		AllowedEKUs: []string{"serverAuth"}, MaxValidity: profile.Duration(12 * time.Hour),
		AllowedProtocols: []string{"api"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.CreateProfileVersion(ctx, store.ProfileRecord{
		TenantID: h.tenant, Name: profileName, Spec: v1Spec, CreatedBy: "alice",
	}); err != nil {
		t.Fatalf("create profile v1: %v", err)
	}
	owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "pinned-dispatch-owner", "")
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	ident, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "pinned-dispatch.example.test", OwnerID: owner.ID,
		Attributes: json.RawMessage(`{"profile_name":"approval-pinned-dispatch"}`),
	})
	if err != nil {
		t.Fatalf("create identity: %v", err)
	}
	requirement, err := h.orch.ProfileApprovalRequirement(ctx, h.tenant, ident.ID)
	if err != nil {
		t.Fatalf("resolve profile requirement: %v", err)
	}
	evidence, err := requirement.IssuanceBinding().EvidenceRefs()
	if err != nil {
		t.Fatalf("build issuance evidence: %v", err)
	}
	evidence = append(evidence,
		"idempotency-key-sha256:"+crypto.SHA256Hex([]byte("pinned-dispatch")))
	request, err := h.orch.EnsureOperationApprovalRequest(ctx, h.tenant, orchestrator.OperationApprovalIntent{
		ResourceKind: "identity", ResourceID: ident.ID, ResourceName: ident.Name,
		Action: "issue", Requester: "alice", FromState: string(orchestrator.StateRequested),
		ToState: string(orchestrator.StateIssued), TargetVersion: 0,
		Reason: "pin the reviewed profile", EvidenceRefs: evidence,
		RequiredApprovals: 1, TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("ensure approval request: %v", err)
	}
	request, err = h.orch.RecordOperationApprovalDecision(ctx, h.tenant, orchestrator.OperationApprovalDecision{
		RequestID: request.ID, IntentDigest: request.IntentDigest,
		Approver: "bob", Decision: store.ApprovalDecisionApprove,
	})
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}
	use, err := store.OperationApprovalUseFromRequest(request)
	if err != nil {
		t.Fatalf("build approved use: %v", err)
	}
	if err := h.orch.TransitionWithSubjectCSRAndApproval(ctx, h.tenant, ident.ID,
		orchestrator.StateIssued, "pin the reviewed profile", "pinned-dispatch", "", use); err != nil {
		t.Fatalf("commit approved lifecycle event: %v", err)
	}
	issue := pendingOutboxByDestination(t, h, "ca.issue")

	// The command is committed under v1. A later same-name v2 deliberately
	// rejects API issuance and the approved 30-day TTL. Delivery must still use
	// v1 from the immutable outbox payload, not today's active profile.
	v2Spec, err := json.Marshal(profile.CertificateProfile{
		Name: profileName, RequiresApproval: true,
		AllowedEKUs: []string{"clientAuth"}, MaxValidity: profile.Duration(time.Hour),
		AllowedProtocols: []string{"acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.CreateProfileVersion(ctx, store.ProfileRecord{
		TenantID: h.tenant, Name: profileName, Spec: v2Spec, CreatedBy: "carol",
	}); err != nil {
		t.Fatalf("create profile v2: %v", err)
	}
	h.handler.defaultProfile = profileName
	baseIssue := h.handler.issue
	var gotTTL time.Duration
	h.handler.issue = func(ctx context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) (crypto.IssuedLeaf, error) {
		gotTTL = ttl
		return baseIssue(ctx, csrDER, ttl, leafProfile)
	}
	if err := h.handler.Deliver(ctx, orchestrator.Message{
		TenantID: h.tenant, Destination: issue.Destination,
		Payload: issue.Payload, IdempotencyKey: issue.IdempotencyKey,
	}); err != nil {
		t.Fatalf("deliver committed approved issuance after profile update: %v", err)
	}
	if gotTTL != 12*time.Hour {
		t.Fatalf("signer TTL = %s, want profile-clamped %s", gotTTL, 12*time.Hour)
	}
	if certs := dispatcherCertificates(t, h); len(certs) != 1 {
		t.Fatalf("certificates after pinned delivery = %d, want 1", len(certs))
	}
}

func TestIssuanceDispatcherRejectsChangedSpecAtPinnedProfileIdentity(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	profileName := "approval-spec-integrity"
	v1Spec, err := json.Marshal(profile.CertificateProfile{
		Name: profileName, AllowedEKUs: []string{"serverAuth"},
		MaxValidity: profile.Duration(365 * 24 * time.Hour), AllowedProtocols: []string{"api"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := h.store.CreateProfileVersion(ctx, store.ProfileRecord{
		TenantID: h.tenant, Name: profileName, Spec: v1Spec, CreatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create profile: %v", err)
	}
	stored, err := h.store.GetProfileVersion(ctx, h.tenant, profileName, rec.Version)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	binding := &store.OperationApprovalIssuanceBinding{
		ProfileName: profileName, ProfileID: stored.ID, ProfileVersion: stored.Version,
		ProfileSpecDigest:   store.ProfileSpecDigest(stored.Spec),
		RequestedTTLSeconds: int64(orchestrator.DefaultIdentityIssuanceTTL / time.Second),
		EffectiveTTLSeconds: int64(orchestrator.DefaultIdentityIssuanceTTL / time.Second),
	}
	changedSpec, err := json.Marshal(profile.CertificateProfile{
		Name: profileName, AllowedEKUs: []string{"clientAuth"},
		MaxValidity: profile.Duration(time.Hour), AllowedProtocols: []string{"acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, updateErr := tx.Exec(ctx, `
			UPDATE certificate_profiles SET spec = $4::jsonb
			 WHERE tenant_id = $1 AND name = $2 AND version = $3`,
			h.tenant, profileName, stored.Version, changedSpec)
		return updateErr
	}); err != nil {
		t.Fatalf("simulate changed spec at same profile identity: %v", err)
	}
	h.handler.issue = func(context.Context, []byte, time.Duration, crypto.LeafProfile) (crypto.IssuedLeaf, error) {
		t.Fatal("signing must not be reached after pinned profile spec drift")
		return crypto.IssuedLeaf{}, nil
	}
	_, err = h.handler.mintServedLeafMaterial(ctx, h.tenant, "owner", "spec-integrity.example.test",
		[]string{"spec-integrity.example.test"}, binding)
	if err == nil || !strings.Contains(err.Error(), "revision evidence drifted") {
		t.Fatalf("same-ID/version changed-spec result = %v, want fail-closed digest mismatch", err)
	}
}

func TestIssuanceDispatcherAuditsThePinnedIdentityProfile(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	const profileName = "identity-bound-audit-profile"
	storeServerTestProfile(t, h.store, h.tenant, profileName, profile.CertificateProfile{
		Name: profileName, AllowedEKUs: []string{"serverAuth"},
		MaxValidity: profile.Duration(8 * time.Hour), AllowedProtocols: []string{"api"},
	})
	record, err := h.store.GetActiveProfile(ctx, h.tenant, profileName)
	if err != nil {
		t.Fatal(err)
	}
	binding := &store.OperationApprovalIssuanceBinding{
		ProfileName: profileName, ProfileID: record.ID, ProfileVersion: record.Version,
		ProfileSpecDigest:   store.ProfileSpecDigest(record.Spec),
		RequestedTTLSeconds: int64(orchestrator.DefaultIdentityIssuanceTTL / time.Second),
		EffectiveTTLSeconds: int64((8 * time.Hour) / time.Second),
	}
	// A different configured default models an identity-level profile override.
	// The audit event must describe the revision actually evaluated, not this
	// unrelated composition-root label.
	h.handler.defaultProfile = "unrelated-served-default"
	if _, err := h.handler.mintServedLeafMaterial(ctx, h.tenant, "owner-audit",
		"identity-bound-audit.example.test", []string{"identity-bound-audit.example.test"}, binding); err != nil {
		t.Fatalf("mint under pinned identity profile: %v", err)
	}
	var audit struct {
		Profile  string `json:"profile"`
		Version  int    `json:"version"`
		Decision string `json:"decision"`
	}
	if err := h.log.Replay(ctx, 0, func(event events.Event) error {
		if event.Type == "issuance.profile_evaluated" {
			return json.Unmarshal(event.Data, &audit)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if audit.Profile != profileName || audit.Version != record.Version || audit.Decision != "allow" {
		t.Fatalf("profile audit = %+v, want pinned %s v%d allow", audit, profileName, record.Version)
	}
}

func TestIssuanceDispatcherRejectsExcludedCSRRequestedEKUBeforeSigning(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	storeServerTestProfile(t, h.store, h.tenant, "tls-server", profile.CertificateProfile{
		Name: "tls-server", AllowedEKUs: []string{"serverAuth"}, MaxValidity: profile.Duration(24 * time.Hour), AllowedProtocols: []string{"api"},
	})

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "client-only.eku.test", DNSNames: []string{"client-only.eku.test"}, RequestedEKUs: []string{"clientAuth"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	h.handler.defaultProfile = "tls-server"
	h.handler.issue = func(context.Context, []byte, time.Duration, crypto.LeafProfile) (crypto.IssuedLeaf, error) {
		t.Fatal("signing must not be reached for an excluded EKU")
		return crypto.IssuedLeaf{}, nil
	}

	_, err = h.handler.enforceProfile(ctx, h.tenant, "platform", csrDER, []string{"client-only.eku.test"}, time.Hour)
	if err == nil || !strings.Contains(err.Error(), `extended key usage "clientAuth"`) {
		t.Fatalf("enforceProfile error = %v, want excluded clientAuth before signing", err)
	}
}

func TestServedProfileRejectsIPSANBeforeSigning(t *testing.T) {
	prof := profile.CertificateProfile{
		Name:               "dns-only",
		AllowedEKUs:        []string{"serverAuth"},
		MaxValidity:        profile.Duration(24 * time.Hour),
		AllowedProtocols:   []string{"api"},
		AllowedDNSSuffixes: []string{"served.test"},
	}

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName:  "api.served.test",
		DNSNames:    []string{"api.served.test"},
		IPAddresses: []net.IP{net.ParseIP("10.0.0.10")},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	info, err := crypto.InspectCSR(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	requestedEKUs := intendedProfileEKUs(info.RequestedEKUs, prof.AllowedEKUs)
	preq := profile.Request{
		KeyAlgorithm:   info.KeyAlgorithm,
		KeyBits:        info.KeyBits,
		RequestedEKUs:  requestedEKUs,
		TTL:            time.Hour,
		DNSNames:       profileDNSNames(info, []string{"api.served.test"}),
		IPAddresses:    info.IPAddresses,
		EmailAddresses: info.EmailAddresses,
		URIs:           info.URIs,
		Protocol:       "api",
	}
	if err := prof.Validate(preq); err == nil || !strings.Contains(err.Error(), "IP SAN") {
		t.Fatalf("served profile request error = %v, want DNS-only profile to reject IP SAN", err)
	}

	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Served SAN Test CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafProfile := leafProfileForCertificateProfile(crypto.LeafProfile{}, prof, requestedEKUs)
	_, err = crypto.SignLeafFromCSRWithProfile(caDER, failOnSignSigner{t: t, inner: caKey}, csrDER, time.Hour, leafProfile)
	if err == nil || !crypto.IsLeafProfileViolation(err) || !strings.Contains(err.Error(), "IP SAN") {
		t.Fatalf("SignLeafFromCSRWithProfile error = %v, want IP SAN profile rejection before signing", err)
	}
}

type failOnSignSigner struct {
	t     *testing.T
	inner crypto.DigestSigner
}

func (s failOnSignSigner) Public() crypto.PublicKey    { return s.inner.Public() }
func (s failOnSignSigner) Algorithm() crypto.Algorithm { return s.inner.Algorithm() }
func (s failOnSignSigner) SignDigest([]byte, crypto.SignOptions) ([]byte, error) {
	s.t.Fatal("signing must not be reached for an IP SAN outside the DNS-only profile")
	return nil, errors.New("signing reached")
}

func TestServedProfileBindsSANPoliciesToLeafProfile(t *testing.T) {
	leaf := leafProfileForCertificateProfile(crypto.LeafProfile{}, profile.CertificateProfile{
		Name:                "san-policy",
		AllowedDNSSuffixes:  []string{"served.test"},
		AllowedIPCIDRs:      []string{"10.0.0.0/24"},
		AllowedEmailDomains: []string{"served.test"},
		AllowedURIPrefixes:  []string{"spiffe://served.test/ns/prod/"},
	}, []string{"serverAuth"})

	if !sameStrings(leaf.PermittedDNSSuffixes, []string{"served.test"}) {
		t.Fatalf("PermittedDNSSuffixes = %v", leaf.PermittedDNSSuffixes)
	}
	if !sameStrings(leaf.PermittedIPCIDRs, []string{"10.0.0.0/24"}) {
		t.Fatalf("PermittedIPCIDRs = %v", leaf.PermittedIPCIDRs)
	}
	if !sameStrings(leaf.PermittedEmailDomains, []string{"served.test"}) {
		t.Fatalf("PermittedEmailDomains = %v", leaf.PermittedEmailDomains)
	}
	if !sameStrings(leaf.PermittedURIPrefixes, []string{"spiffe://served.test/ns/prod/"}) {
		t.Fatalf("PermittedURIPrefixes = %v", leaf.PermittedURIPrefixes)
	}
}

func TestProtocolIssuerServedProfileControlsAndRejectsLeafEKUs(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	storeServerTestProfile(t, h.store, h.tenant, "tls-server", profile.CertificateProfile{
		Name: "tls-server", AllowedEKUs: []string{"serverAuth"}, MaxValidity: profile.Duration(24 * time.Hour), AllowedProtocols: []string{"acme"},
	})

	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Protocol EKU CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var issuedEKUs []string
	called := 0
	issuer := &protocolIssuer{
		issue: func(_ context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) ([]byte, error) {
			called++
			leafDER, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csrDER, ttl, leafProfile)
			if err != nil {
				return nil, err
			}
			info, err := certinfo.Inspect(leafDER)
			if err != nil {
				return nil, err
			}
			issuedEKUs = info.ExtKeyUsages
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), nil
		},
		orch: h.orch, idem: orchestrator.NewIdempotency(h.store), store: h.store, log: h.log, caID: IssuingCAID(), defaultProfile: "tls-server",
	}

	serverCSR := serverTestCSR(t, "proto.eku.test", nil)
	if _, err := issuer.IssueProtocolLeaf(ctx, h.tenant, "acme", "eku-positive", serverCSR, time.Hour); err != nil {
		t.Fatalf("protocol issue: %v", err)
	}
	if called != 1 {
		t.Fatalf("signing calls = %d, want 1", called)
	}
	if !sameStrings(issuedEKUs, []string{"serverAuth"}) {
		t.Fatalf("protocol issued EKUs = %v, want exactly [serverAuth]", issuedEKUs)
	}

	for _, protocolName := range []string{"acme", "est", "scep", "cmp", "ssh", "spiffe"} {
		t.Run("deny before signing/"+protocolName, func(t *testing.T) {
			profileName := "tls-server-" + protocolName
			storeServerTestProfile(t, h.store, h.tenant, profileName, profile.CertificateProfile{
				Name: profileName, AllowedEKUs: []string{"serverAuth"}, MaxValidity: profile.Duration(24 * time.Hour), AllowedProtocols: []string{protocolName},
			})
			issuer.defaultProfile = profileName
			before := called
			clientCSR := serverTestCSR(t, "client-only."+protocolName+".proto.test", []string{"clientAuth"})
			if _, err := issuer.IssueProtocolLeaf(ctx, h.tenant, protocolName, "eku-negative-"+protocolName, clientCSR, time.Hour); err == nil || !strings.Contains(err.Error(), `extended key usage "clientAuth"`) {
				t.Fatalf("protocol %s excluded EKU error = %v, want clientAuth profile rejection", protocolName, err)
			}
			if called != before {
				t.Fatalf("protocol %s reached signing after rejected CSR: calls %d -> %d", protocolName, before, called)
			}
		})
	}
}

func TestSCEPEnrollerHonorsVerifiedPolicyProfileOverGlobalDefault(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	storeServerTestProfile(t, h.store, h.tenant, "acme-only-default", profile.CertificateProfile{
		Name: "acme-only-default", MaxValidity: profile.Duration(24 * time.Hour), AllowedProtocols: []string{"acme"},
	})
	storeServerTestProfile(t, h.store, h.tenant, "mobile-scep", profile.CertificateProfile{
		Name: "mobile-scep", MaxValidity: profile.Duration(24 * time.Hour), AllowedProtocols: []string{"scep"},
	})
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Policy-Selected SCEP CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	signCalls := 0
	issuer := &protocolIssuer{
		issue: func(_ context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) ([]byte, error) {
			signCalls++
			leaf, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csrDER, ttl, leafProfile)
			if err != nil {
				return nil, err
			}
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), nil
		},
		orch: h.orch, idem: orchestrator.NewIdempotency(h.store), store: h.store, log: h.log,
		caID: IssuingCAID(), defaultProfile: "acme-only-default",
	}
	adapter := enrollerAdapter{tenantID: h.tenant, issuer: issuer}
	csr := serverTestCSR(t, "policy-selected.scep.test", nil)
	leaf, err := adapter.Enroll(t.Context(), csr, "mobile-scep", "scep", "policy-selected-scep-1")
	if err != nil {
		t.Fatalf("verified MDM profile was overridden: %v", err)
	}
	if len(leaf) == 0 || signCalls != 1 {
		t.Fatalf("selected profile mint leaf bytes=%d sign calls=%d", len(leaf), signCalls)
	}
}

func TestProtocolIssuerRecoversRecordedDERBeforeRetryingSigner(t *testing.T) {
	for _, gap := range []string{"projection rollback", "side effects committed"} {
		t.Run(gap, func(t *testing.T) {
			h := newIssuanceDispatcherHarness(t)
			ctx := context.Background()

			caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(caKey.Destroy)
			caDER, err := crypto.SelfSignedCACert(caKey, "Protocol Crash Gap CA", 24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}

			var firstDER []byte
			signCalls := 0
			issuer := &protocolIssuer{
				issue: func(_ context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) ([]byte, error) {
					signCalls++
					leafDER, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csrDER, ttl, leafProfile)
					if err != nil {
						return nil, err
					}
					if firstDER == nil {
						firstDER = append([]byte(nil), leafDER...)
					}
					return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), nil
				},
				orch: h.orch, idem: orchestrator.NewIdempotency(h.store), store: h.store, log: h.log, caID: IssuingCAID(),
			}

			idemKey := "protocol-issue:correct-001-protocol"
			checkGap := prepareCertificateRecoveryGap(t, h, idemKey, gap, &issuer.afterIssueSideEffects)
			csrDER := serverTestCSR(t, "correct-001.protocol.test", nil)
			_, firstErr := issuer.IssueProtocolLeaf(ctx, h.tenant, "acme", "correct-001-protocol", csrDER, time.Hour)
			checkGap(firstErr)
			raw, err := issuer.IssueProtocolLeaf(ctx, h.tenant, "acme", "correct-001-protocol", csrDER, time.Hour)
			if err != nil {
				t.Fatalf("retry protocol issue: %v", err)
			}
			if signCalls != 1 {
				t.Fatalf("protocol signer calls = %d, want 1; retry must not mint another leaf", signCalls)
			}
			if !bytes.Equal(raw, firstDER) {
				t.Fatal("protocol retry did not return the DER from the first recorded certificate")
			}
		})
	}
}

type issuanceDispatcherHarness struct {
	store   *store.Store
	log     *events.Log
	outbox  *orchestrator.Outbox
	orch    *orchestrator.Orchestrator
	handler *issuanceDispatcher
	tenant  string
}

func newIssuanceDispatcherHarness(t *testing.T) *issuanceDispatcherHarness {
	t.Helper()
	if testing.Short() {
		t.Skip("starts embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })

	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Test Issuance Dispatcher CA", 90*24*time.Hour)
	if err != nil {
		t.Fatalf("self-signed CA: %v", err)
	}

	outbox := orchestrator.NewOutbox(st)
	idem := orchestrator.NewIdempotency(st)
	orch := orchestrator.NewOrchestrator(log, st, outbox)
	// Legacy issuance now retains a tenant-bound encrypted subject before the
	// first signature. Exercise real sealing even in the software-CA fixture.
	credentialKEK, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x64}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(credentialKEK.Destroy)
	handler := &issuanceDispatcher{
		connectorPayloadKey: credentialKEK,
		chainPEM:            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		issue: func(_ context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) (crypto.IssuedLeaf, error) {
			return crypto.SignLeafFromCSRWithValidity(caDER, caKey, csrDER, ttl, leafProfile)
		},
		orch: orch, idem: idem, store: st, log: log,
		// B2: the dispatcher queues endpoint.renew work for agent-executed
		// targets, so the harness needs the same outbox the served binary wires.
		// Without it that branch fails closed — correctly, but invisibly to any
		// test that never reaches it.
		outbox: outbox,
	}
	h := &issuanceDispatcherHarness{
		store: st, log: log, outbox: outbox, orch: orch, handler: handler,
		tenant: "11111111-1111-1111-1111-111111111111",
	}
	// Use the same event-sourced registration prerequisite as real bootstrap.
	svc := app.New(log, st, nil)
	t.Cleanup(svc.Close)
	if err := svc.RegisterTenant(ctx, h.tenant, "dispatcher-renewal", "bootstrap-dispatcher-tenant"); err != nil {
		t.Fatalf("register fixture tenant: %v", err)
	}
	return h
}

func storeServerTestProfile(t *testing.T, s *store.Store, tenant, name string, p profile.CertificateProfile) {
	t.Helper()
	spec, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateProfileVersion(context.Background(), store.ProfileRecord{
		TenantID: tenant, Name: name, Spec: spec, CreatedBy: "test",
	}); err != nil {
		t.Fatalf("CreateProfileVersion: %v", err)
	}
}

func serverTestCSR(t *testing.T, cn string, requestedEKUs []string) []byte {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: cn, DNSNames: []string{cn}, RequestedEKUs: requestedEKUs,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csrDER
}

func sameStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] { // #nosec G602 -- fixed-shape test data; the index is in range by construction (CWE-118)
			return false
		}
	}
	return true
}

func dispatchOutbox(t *testing.T, h *issuanceDispatcherHarness, want int) {
	t.Helper()
	n, err := h.outbox.Dispatch(context.Background(), h.handler)
	if err != nil {
		t.Fatalf("dispatch outbox: %v", err)
	}
	if n != want {
		t.Fatalf("dispatched %d outbox rows, want %d", n, want)
	}
}

func pendingOutboxByDestination(t *testing.T, h *issuanceDispatcherHarness, dest string) orchestrator.Record {
	t.Helper()
	pending, err := h.outbox.Pending(context.Background(), h.tenant)
	if err != nil {
		t.Fatalf("pending outbox: %v", err)
	}
	for _, r := range pending {
		if r.Destination == dest {
			return r
		}
	}
	t.Fatalf("no pending %s outbox row in %+v", dest, pending)
	return orchestrator.Record{}
}

func dispatcherCertificates(t *testing.T, h *issuanceDispatcherHarness) []store.Certificate {
	t.Helper()
	certs, err := h.store.ListCertificatesPage(context.Background(), h.tenant, store.ZeroUUID, nil, 100, nil)
	if err != nil {
		t.Fatalf("list certificates: %v", err)
	}
	return certs
}

// Exercise two real crash boundaries: an event whose SQL projection rolls back,
// and committed side effects whose outer idempotency completion has not run.
// These disposable SQL triggers never touch the customer deployment.
func prepareCertificateRecoveryGap(t *testing.T, h *issuanceDispatcherHarness, key, gap string, hook *func(context.Context) error) func(error) {
	t.Helper()
	const marker = "owned certificate recovery gap"
	cleanup := func() {}
	if gap == "projection rollback" {
		_, err := h.store.SystemPool().Exec(t.Context(), `CREATE FUNCTION issued_recording_gap() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.tenant_id='11111111-1111-1111-1111-111111111111'::uuid THEN RAISE EXCEPTION 'owned certificate recovery gap'; END IF; RETURN NEW; END $$;
CREATE TRIGGER issued_recording_gap BEFORE INSERT ON certificates FOR EACH ROW EXECUTE FUNCTION issued_recording_gap()`)
		if err != nil {
			t.Fatal(err)
		}
		cleanup = func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := h.store.SystemPool().Exec(ctx, `DROP TRIGGER IF EXISTS issued_recording_gap ON certificates; DROP FUNCTION IF EXISTS issued_recording_gap()`); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(cleanup)
	} else {
		*hook = func(context.Context) error { return errors.New(marker) }
	}
	return func(firstErr error) {
		t.Helper()
		if firstErr == nil || !strings.Contains(firstErr.Error(), marker) {
			t.Fatalf("first issue missed %s: %v", gap, firstErr)
		}
		var retained []events.Event
		if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
			if e.TenantID != h.tenant || e.Type != projections.EventCertificateRecorded {
				return nil
			}
			var pl projections.CertificateRecorded
			if err := json.Unmarshal(e.Data, &pl); err != nil {
				return err
			}
			if pl.IssuanceIdempotencyKey == key {
				retained = append(retained, e)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if len(retained) != 1 {
			t.Fatalf("crash retained %d certificate events, want exactly one", len(retained))
		}
		rows, err := h.store.ListCertificatesByIssuanceIdempotencyKey(t.Context(), h.tenant, key)
		want := 0
		if gap == "side effects committed" {
			want = 1
		}
		if err != nil || len(rows) != want {
			t.Fatalf("crash projection rows=%d want=%d: %v", len(rows), want, err)
		}
		var receipts, issued int
		if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
			if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM certificate_metadata_receipts WHERE tenant_id=$1 AND event_id=$2`, h.tenant, retained[0].ID).Scan(&receipts); err != nil {
				return err
			}
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM ca_issued_certs WHERE tenant_id=$1`, h.tenant).Scan(&issued)
		}); err != nil {
			t.Fatal(err)
		}
		if receipts != want || issued != want {
			t.Fatalf("crash committed receipts=%d serial rows=%d, want=%d", receipts, issued, want)
		}
		*hook = nil
		cleanup()
	}
}

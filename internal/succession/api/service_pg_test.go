// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	succapi "trstctl.com/trstctl/internal/succession/api"
	"trstctl.com/trstctl/internal/succession/recovery"
	"trstctl.com/trstctl/internal/succession/retirement"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
)

func openStorePCAS(t *testing.T) *corestore.Store {
	t.Helper()
	ctx := context.Background()
	cs, err := corestore.Open(ctx, testDSN)
	if err != nil {
		t.Fatalf("core open: %v", err)
	}
	t.Cleanup(cs.Close)
	cs.WithExtraMigrations(pcasstore.MigrationsFS())
	if err := cs.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return cs
}

func TestKEMRequestStatusResolvesConfiguredOutboxTopic(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	svc := succapi.NewService(cs, log, orchestrator.NewOutbox(cs),
		succapi.WithOutboxTopics("", "", "qa.pcas.kem-rewrap"))
	seedKEMIdentity(t, cs, "spiffe://qa.local/kem-status", 0)
	queued, err := svc.RequestKEMRewrap(ctx, tenantA, succapi.KEMRewrapRequest{
		IdentityID:       "spiffe://qa.local/kem-status",
		SigningAlgorithm: string(crypto.ECDSAP384), KEMAlgorithm: "ML-KEM-768",
	})
	if err != nil {
		t.Fatal(err)
	}
	if queued.StatusURL != "/api/v1/pcas/requests/"+queued.RequestID {
		t.Fatalf("queued KEM status URL = %q, want followable request status", queued.StatusURL)
	}
	status, found, err := svc.GetRequestStatus(ctx, tenantA, queued.RequestID)
	if err != nil || !found || status.Kind != "kem_rewrap" || status.Status != "pending" {
		t.Fatalf("configured KEM request readback: found=%t status=%+v err=%v", found, status, err)
	}
}

func TestKEMRequestRecoversLostResponseAndProjection(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	svc := succapi.NewService(cs, log, orchestrator.NewOutbox(cs))
	seedKEMIdentity(t, cs, "spiffe://qa.local/kem-retry", 0)
	req := succapi.KEMRewrapRequest{
		IdentityID:       "spiffe://qa.local/kem-retry",
		SigningAlgorithm: string(crypto.ECDSAP384), KEMAlgorithm: "ML-KEM-768",
		Stages: []string{"first", "second"}, OperationID: "kem-lost-response-1",
	}
	first, err := svc.RequestKEMRewrap(ctx, tenantA, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM pcas_rewrap_job
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND job_id = $1`, first.RequestID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// A new API service has no in-process response cache. The durable outbox
	// command and event identity must recover the original result on its own.
	svc = succapi.NewService(cs, log, orchestrator.NewOutbox(cs))
	second, err := svc.RequestKEMRewrap(ctx, tenantA, req)
	if err != nil || first.RequestID != second.RequestID || !first.QueuedAt.Equal(second.QueuedAt) {
		t.Fatalf("same operation did not recover original receipt: first=%+v second=%+v err=%v", first, second, err)
	}
	status, err := svc.RewrapStatus(ctx, tenantA, req.IdentityID, 0)
	if err != nil || len(status.Jobs) != 2 || status.Complete {
		t.Fatalf("lost stage projection was not restored from source: status=%+v err=%v", status, err)
	}
	var count int
	if err := cs.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND idempotency_key = $1`, first.RequestID).Scan(&count)
	}); err != nil || count != 1 {
		t.Fatalf("retry created duplicate outbox work: count=%d err=%v", count, err)
	}
	req.Stages = []string{"changed"}
	if _, err := svc.RequestKEMRewrap(ctx, tenantA, req); err == nil {
		t.Fatal("same operation ID accepted a different KEM stage set")
	}
}

func TestKEMRequestRejectsCrossTenantSignerHandleBeforeOutbox(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	svc := succapi.NewService(cs, log, orchestrator.NewOutbox(cs))
	const identityID = "spiffe://qa.local/kem-tenant-fence"
	otherTenant := "22222222-2222-4222-8222-222222222222"
	_, err = svc.RequestKEMRewrap(ctx, tenantA, succapi.KEMRewrapRequest{
		IdentityID: identityID, PredecessorEpoch: 0,
		PredecessorHandle: succession.TenantKeyHandle(otherTenant, identityID, 0),
		SigningAlgorithm:  string(crypto.ECDSAP384), KEMAlgorithm: "ML-KEM-768",
		OperationID: "kem-cross-tenant-handle-refusal",
	})
	if err == nil || !strings.Contains(err.Error(), "tenant") {
		t.Fatalf("cross-tenant KEM predecessor handle admitted: %v", err)
	}
	if _, found, err := log.EventByID(ctx, succession.KEMRewrapRequestEventID(tenantA,
		succession.KEMRewrapOperationRequestID(tenantA, "kem-cross-tenant-handle-refusal"))); err != nil || found {
		t.Fatalf("cross-tenant KEM handle created an authority event: found=%t err=%v", found, err)
	}
}

func TestPCASBreadthStatusReadsConfiguredAndCanonicalTopics(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	outbox := orchestrator.NewOutbox(cs)
	svc := succapi.NewService(cs, nil, outbox,
		succapi.WithOutboxTopics("qa.recovery.topic", "qa.federation.topic", "qa.kem.topic"))
	for _, tc := range []struct{ id, destination, kind string }{
		{"qa-status-recovery-custom", "qa.recovery.topic", "recovery"},
		{"qa-status-federation-custom", "qa.federation.topic", "federation_import"},
		{"qa-status-kem-canonical", succapi.KEMRewrapDestination, "kem_rewrap"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			if err := cs.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				_, err := outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
					TenantID: tenantA, Destination: tc.destination,
					IdempotencyKey: tc.id, Payload: []byte(`{}`),
				})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			status, found, err := svc.GetRequestStatus(ctx, tenantA, tc.id)
			if err != nil || !found || status.Kind != tc.kind || status.Status != "pending" {
				t.Fatalf("status: found=%t answer=%+v err=%v", found, status, err)
			}
			if _, found, err := svc.GetRequestStatus(ctx,
				"22222222-2222-4222-8222-222222222222", tc.id); err != nil || found {
				t.Fatalf("another tenant read request: found=%t err=%v", found, err)
			}
		})
	}
}

func TestService_RegisterIssuerRefusesUnavailableCustodyBeforePersist(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	caDER, err := crypto.SelfSignedCACert(signer, "qa issuer", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	svc := succapi.NewService(cs, nil, nil)
	const issuerID = "qa-unbound-issuer"
	if _, err := cs.InsertCAAuthority(ctx, corestore.CAAuthority{
		TenantID: tenantA, CommonName: "qa issuer", Kind: "root", Serial: "qa-issuer-serial",
		CertificatePEM: string(crypto.EncodeCertificatePEM(caDER)), SignerHandle: "missing-signer-handle",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RegisterIssuerAuthority(ctx, tenantA, succapi.IssuerAuthorityRequest{
		IssuerID: issuerID, IdentityID: "spiffe://qa.local/unbound-ca", CurrentEpoch: 1,
		CAKeyHandle: "missing-signer-handle", CACertDER: caDER,
	}); err == nil {
		t.Fatal("issuer registration accepted a key handle with no isolated signer custody")
	}
	if _, found, err := pcasstore.New(cs).GetIssuerAuthority(ctx, tenantA, issuerID); err != nil || found {
		t.Fatalf("refused issuer persisted: found=%t err=%v", found, err)
	}
}

func TestService_IssuerLeafRefusesSupersededManagedCA(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	caDER, err := crypto.SelfSignedCACert(signer, "retired QA CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	const handle = "qa-superseded-ca-handle"
	if _, err := cs.InsertCAAuthority(ctx, corestore.CAAuthority{
		TenantID: tenantA, CommonName: "retired QA CA", Kind: "root", Status: "superseded",
		Serial: "qa-superseded-serial", CertificatePEM: string(crypto.EncodeCertificatePEM(caDER)),
		SignerHandle: handle,
	}); err != nil {
		t.Fatal(err)
	}
	const issuerID = "qa-superseded-pcas-issuer"
	fixtureEvent, err := succession.Encode(succession.IssuerAuthorityRegisteredV1{
		TenantID: tenantA, IssuerID: issuerID, IdentityID: "spiffe://qa.local/superseded-ca",
		CurrentEpoch: 0, CAKeyHandle: handle, CACertDER: caDER,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixtureEvent.Sequence, fixtureEvent.Time = 1, time.Now().UTC()
	if err := pcasstore.New(cs).ApplyIssuerAuthorityEvent(ctx, fixtureEvent); err != nil {
		t.Fatal(err)
	}
	svc := succapi.NewService(cs, nil, nil)
	if _, err := svc.IssueIssuerLeaf(ctx, tenantA, succapi.IssueLeafRequest{IssuerID: issuerID}); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("superseded CA issuer request = %v, want authority refusal before signer", err)
	}
}

func TestIssuerProjectionDelayedPredecessorCannotReplaceCurrentBinding(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	repo := pcasstore.New(cs)
	const issuerID = "qa-issuer-replay-order"
	event := func(sequence uint64, handle string) events.Event {
		t.Helper()
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		cert, err := crypto.SelfSignedCACert(key, handle, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := succession.Encode(succession.IssuerAuthorityRegisteredV1{
			TenantID: tenantA, IssuerID: issuerID, IdentityID: "spiffe://qa.local/issuer-order",
			CurrentEpoch: 1, CAKeyHandle: handle, CACertDER: cert,
		})
		if err != nil {
			t.Fatal(err)
		}
		ev.Sequence, ev.Time = sequence, time.Now().UTC()
		return ev
	}
	old := event(1, "qa-issuer-old")
	current := event(2, "qa-issuer-current")
	for _, ev := range []events.Event{old, current, old} {
		if err := repo.ApplyIssuerAuthorityEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	got, found, err := repo.GetIssuerAuthority(ctx, tenantA, issuerID)
	if err != nil || !found || got.CAKeyHandle != "qa-issuer-current" {
		t.Fatalf("delayed predecessor replaced issuer: found=%t handle=%q err=%v", found, got.CAKeyHandle, err)
	}
}

// A retirement policy must target the key the tenant's signer actually minted.
// A blank operator handle cannot silently select the old unscoped test handle,
// and an explicit handle cannot name another tenant's signer key.
func TestConfigureRetirementPolicyBindsTenantPredecessorHandle(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	svc := succapi.NewService(cs, nil, nil)
	rpKey, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := json.Marshal([]map[string]any{{"relying_party": "rp1", "public_der": rpKey.Public().DER}})
	if err != nil {
		t.Fatal(err)
	}
	id := "spiffe://d/retirement-bound"
	req := succapi.RetirementPolicyRequest{IdentityID: id, PredecessorEpoch: 0,
		Threshold: 1, Roster: roster, ValidityWindowSeconds: 3600}
	want := succession.TenantKeyHandle(tenantA, id, 0)
	got, err := svc.ConfigureRetirementPolicy(ctx, tenantA, req)
	if err != nil {
		t.Fatal(err)
	}
	if got.PredecessorHandle != want {
		t.Fatalf("policy targeted %q; tenant-bound predecessor is %q", got.PredecessorHandle, want)
	}
	stored, found, err := svc.RetirementStatus(ctx, tenantA, id, 0)
	if err != nil || !found || stored.PredecessorHandle != want {
		t.Fatalf("stored policy handle = %q, found=%t, err=%v; want %q", stored.PredecessorHandle, found, err, want)
	}
	req.PredecessorHandle = succession.TenantKeyHandle("22222222-2222-4222-8222-222222222222", id, 0)
	if _, err := svc.ConfigureRetirementPolicy(ctx, tenantA, req); err == nil {
		t.Fatal("another tenant's predecessor handle was accepted")
	}
}

// TestService_FetchChain_Verifiable: the concrete service reads the RLS store and
// returns a chain that verifies offline (PCAS-07) — acceptance 2.
func TestService_FetchChain_Verifiable(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	repo := pcasstore.New(cs)
	id := "spiffe://d/fetch"

	sc, err := succession.BuildSampleChain(crypto.NewSoftwareBackend(), "spiffe://d", id, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range sc.Records {
		enc, _ := json.Marshal(rec)
		if err := repo.AppendRecord(ctx, tenantA, pcasstore.Record{
			IdentityID: id, Epoch: rec.Fields.Epoch, PredecessorEpoch: rec.Fields.PredecessorEpoch,
			PredecessorAlg: string(rec.Fields.PredecessorAlg), SuccessorAlg: string(rec.Fields.SuccessorAlg),
			SuccessorPub: rec.Fields.SuccessorPub, Encoded: enc,
		}); err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}

	svc := succapi.NewService(cs, nil, nil)
	resp, err := svc.FetchChain(ctx, tenantA, id)
	if err != nil {
		t.Fatalf("FetchChain: %v", err)
	}
	if resp.Count != len(sc.Records) {
		t.Fatalf("count = %d, want %d", resp.Count, len(sc.Records))
	}
	var records []succession.SuccessionRecord
	for _, b := range resp.Records {
		var rec succession.SuccessionRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
	}
	if err := succession.VerifyChain(sc.Genesis, records, 0); err != nil {
		t.Fatalf("chain from store does not verify: %v", err)
	}
}

// A new identity cannot receive a misleading queued response until the
// operator has registered and verified its signer-held genesis.
func TestService_RequestSuccession_RefusesMissingGenesis(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	outbox := orchestrator.NewOutbox(cs)
	svc := succapi.NewService(cs, nil, outbox)

	_, err := svc.RequestSuccession(ctx, tenantA, succapi.RequestSuccessionRequest{
		IdentityID: "spiffe://d/enq", CredentialType: "x509", TargetAlgorithm: "ML-DSA-65",
	})
	if err == nil || !strings.Contains(err.Error(), "registered genesis") {
		t.Fatalf("missing genesis: %v", err)
	}
	var n int
	if err := cs.SystemPool().QueryRow(ctx,
		`SELECT count(*) FROM outbox WHERE destination = $1`,
		succapi.SuccessionRequestDestination).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("outbox rows for unregistered identity = %d, want 0", n)
	}
}

func TestService_RequestRecoveryRefusesMissingOrMismatchedPolicyBeforeOutbox(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	outbox := orchestrator.NewOutbox(cs)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	svc := succapi.NewService(cs, log, outbox)
	root, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	otherRoot, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	const id = "spiffe://d/recovery-policy-bound"
	request := succapi.RecoveryRequest{IdentityID: id, TargetAlgorithm: "ECDSA-P256",
		SuccessorHandle: succession.TenantKeyHandle(tenantA, id, 2), Epoch: 2,
		TrustRootDER: root.Public().DER, Authorization: json.RawMessage(`{}`)}
	if _, err := svc.RequestRecovery(ctx, tenantA, request); err == nil || !strings.Contains(err.Error(), "recovery policy") {
		t.Fatalf("missing recovery policy request = %v, want refusal before outbox", err)
	}
	roster, err := json.Marshal([]map[string]any{{"ID": "custodian-1", "PubDER": approver.Public().DER}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfigureRecoveryPolicy(ctx, tenantA, succapi.RecoveryPolicyRequest{
		IdentityID: id, Threshold: 1, Roster: roster, TrustRootDER: root.Public().DER,
	}); err != nil {
		t.Fatal(err)
	}
	request.TrustRootDER = otherRoot.Public().DER
	if _, err := svc.RequestRecovery(ctx, tenantA, request); err == nil || !strings.Contains(err.Error(), "trust root") {
		t.Fatalf("mismatched recovery trust root request = %v, want refusal before outbox", err)
	}
	request.TrustRootDER = root.Public().DER
	const otherTenant = "22222222-2222-4222-8222-222222222222"
	otherRequest := request
	otherRequest.SuccessorHandle = succession.TenantKeyHandle(otherTenant, id, request.Epoch)
	if _, err := svc.RequestRecovery(ctx, otherTenant, otherRequest); err == nil || !strings.Contains(err.Error(), "recovery policy") {
		t.Fatalf("another tenant's recovery policy request = %v, want refusal before outbox", err)
	}
	request.Authorization, err = json.Marshal(map[string]any{
		"Threshold": 1, "Roster": []map[string]any{{"ID": "wrong-custodian", "PubDER": approver.Public().DER}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RequestRecovery(ctx, tenantA, request); err == nil || !strings.Contains(err.Error(), "roster") {
		t.Fatalf("mismatched recovery roster request = %v, want refusal before outbox", err)
	}
	request.Authorization, err = json.Marshal(map[string]any{
		"Threshold": 1, "Roster": []map[string]any{{"ID": "custodian-1", "PubDER": approver.Public().DER}},
		"Statement": map[string]any{"DeploymentScope": "", "IdentityID": id, "TenantID": tenantA,
			"Epoch": 2, "SuccessorAlg": "ECDSA-P256", "SuccessorPub": approver.Public().DER},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RequestRecovery(ctx, tenantA, request); err == nil || !strings.Contains(err.Error(), "signatures") {
		t.Fatalf("unsigned recovery request = %v, want refusal before outbox", err)
	}
	var n int
	if err := cs.SystemPool().QueryRow(ctx,
		`SELECT count(*) FROM outbox WHERE destination = $1`,
		succapi.RecoveryRequestDestination).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("recovery outbox rows after refused requests = %d, want 0", n)
	}
}

// A signed recovery approval is authority over one exact successor public key,
// not authority to ask the isolated signer to use an arbitrary named key. The
// control plane must reject a foreign or unprepared handle before enqueuing.
func TestService_RequestRecoveryRequiresPreparedTenantSuccessor(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	outbox := orchestrator.NewOutbox(cs)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	svc := succapi.NewService(cs, log, outbox)
	backend := crypto.NewSoftwareBackend()
	root, err := backend.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := backend.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	successor, err := backend.GenerateKey(crypto.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	const identity = "spiffe://qa.local/recovery-handle-bound"
	roster := []recovery.Approver{{ID: "qa-custodian", PubDER: approver.Public().DER}}
	rosterJSON, err := json.Marshal(roster)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfigureRecoveryPolicy(ctx, tenantA, succapi.RecoveryPolicyRequest{
		IdentityID: identity, Threshold: 1, Roster: rosterJSON, TrustRootDER: root.Public().DER,
	}); err != nil {
		t.Fatal(err)
	}
	statement := recovery.RecoveryStatement{
		DeploymentScope: "spiffe://qa.local", IdentityID: identity, TenantID: tenantA,
		Epoch: 1, SuccessorAlg: string(successor.Algorithm()), SuccessorPub: successor.Public().DER,
		Nonce: "qa-exact-successor",
	}
	rosterSig, err := recovery.SignRoster(root, 1, roster)
	if err != nil {
		t.Fatal(err)
	}
	approvalSig, err := recovery.SignApproval(approver, statement)
	if err != nil {
		t.Fatal(err)
	}
	authJSON, err := json.Marshal(recovery.RecoveryAuthorization{
		Statement: statement, Threshold: 1, Roster: roster, RosterSig: rosterSig,
		Approvals: []recovery.Approval{{ApproverID: "qa-custodian", Signature: approvalSig}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, handle := range []string{
		succession.TenantKeyHandle("22222222-2222-4222-8222-222222222222", identity, 1),
		succession.TenantKeyHandle(tenantA, identity, 1),
	} {
		_, err := svc.RequestRecovery(ctx, tenantA, succapi.RecoveryRequest{
			IdentityID: identity, DeploymentScope: statement.DeploymentScope,
			TargetAlgorithm: statement.SuccessorAlg, SuccessorHandle: handle,
			PredecessorEpoch: 0, Epoch: 1, PredecessorAlgorithm: string(crypto.ECDSAP256),
			PredecessorPublicDER: []byte("qa-lost-predecessor"), TrustRootDER: root.Public().DER,
			Authorization: authJSON,
		})
		if err == nil {
			t.Fatalf("recovery accepted unprepared or foreign signer handle %q", handle)
		}
	}
	var queued int
	if err := cs.SystemPool().QueryRow(ctx,
		`SELECT count(*) FROM outbox WHERE destination = $1`,
		succapi.RecoveryRequestDestination).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if queued != 0 {
		t.Fatalf("unprepared recovery queued %d outbox calls, want zero", queued)
	}
}

func TestService_RecoveryPolicyAppendsPublicEventBeforeServing(t *testing.T) {
	ctx := context.Background()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	cs := openStorePCAS(t)
	svc := succapi.NewService(cs, log, nil)
	root, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	member, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := json.Marshal([]map[string]any{{"ID": "custodian-1", "PubDER": member.Public().DER}})
	if err != nil {
		t.Fatal(err)
	}
	const id = "spiffe://d/recovery-event-source"
	command := succapi.RecoveryPolicyRequest{
		IdentityID: id, Threshold: 1, Roster: roster, TrustRootDER: root.Public().DER,
		OperationID: "qa-recovery-policy-lost-response",
	}
	if _, err := svc.ConfigureRecoveryPolicy(ctx, tenantA, command); err != nil {
		t.Fatal(err)
	}
	served, visible, err := svc.RecoveryPolicy(ctx, tenantA, id)
	var servedRoster []map[string]any
	if parseErr := json.Unmarshal(served.Roster, &servedRoster); parseErr != nil {
		t.Fatalf("decode served recovery roster: %v", parseErr)
	}
	if err != nil || !visible || served.Threshold != 1 || len(servedRoster) != 1 || servedRoster[0]["ID"] != "custodian-1" ||
		!bytes.Equal(served.TrustRootDER, root.Public().DER) {
		t.Fatalf("enforced policy readback: visible=%t threshold=%d members=%d err=%v", visible, served.Threshold, len(servedRoster), err)
	}
	if _, visible, err := svc.RecoveryPolicy(ctx, "22222222-2222-2222-2222-222222222222", id); err != nil || visible {
		t.Fatalf("another tenant can read recovery authority: visible=%t err=%v", visible, err)
	}
	if _, err := svc.ConfigureRecoveryPolicy(ctx, tenantA, command); err != nil {
		t.Fatalf("retry of same operation after event append: %v", err)
	}
	differentRoot, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	conflict := command
	conflict.TrustRootDER = differentRoot.Public().DER
	if _, err := svc.ConfigureRecoveryPolicy(ctx, tenantA, conflict); err == nil {
		t.Fatal("changed payload reused the recovery-policy idempotency key")
	}
	if _, err := svc.ConfigureRecoveryPolicy(ctx, tenantA, command); err != nil {
		t.Fatal(err)
	}
	var found bool
	var first events.Event
	var eventCount int
	if err := log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.Type == "nhi.recovery.policy.configured" && ev.TenantID == tenantA {
			eventCount++
			first = ev
			var payload struct {
				IdentityID string `json:"identity_id"`
				Threshold  int    `json:"threshold"`
			}
			if err := json.Unmarshal(ev.Data, &payload); err != nil {
				return err
			}
			found = payload.IdentityID == id && payload.Threshold == 1
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("recovery policy was served without an immutable tenant-bound event")
	}
	if eventCount != 1 {
		t.Fatalf("same operation emitted %d policy events, want one", eventCount)
	}
	proj := pcasstore.NewRecoveryPolicyProjection(cs)
	if err := proj.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if _, visible, err := svc.RecoveryPolicy(ctx, tenantA, id); err != nil || visible {
		t.Fatalf("policy remained served after reset: visible=%t err=%v", visible, err)
	}
	if _, found, err := pcasstore.New(cs).GetRecoveryPolicy(ctx, tenantA, id); err != nil || found {
		t.Fatalf("policy after projection reset: found=%t err=%v", found, err)
	}
	if err := log.Replay(ctx, 0, func(ev events.Event) error { return proj.Apply(ctx, ev) }); err != nil {
		t.Fatal(err)
	}
	served, visible, err = svc.RecoveryPolicy(ctx, tenantA, id)
	if err != nil || !visible || served.Threshold != 1 || !bytes.Equal(served.TrustRootDER, root.Public().DER) {
		t.Fatalf("policy not served after event replay: visible=%t policy=%+v err=%v", visible, served, err)
	}
	got, found, err := pcasstore.New(cs).GetRecoveryPolicy(ctx, tenantA, id)
	if err != nil || !found || got.Threshold != 1 || string(got.TrustRootDER) != string(root.Public().DER) {
		t.Fatalf("policy after event replay: found=%t threshold=%d err=%v", found, got.Threshold, err)
	}
	newRoot, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	// C0185: the permission to write policies is not enough to swap an
	// identity's custodians. A different policy needs the current trust root's
	// signature over the exact change; a signature by the new root, or one for
	// another change, is refused and appends nothing.
	members := []recovery.Approver{{ID: "custodian-1", PubDER: member.Public().DER}}
	current := recovery.Policy{TrustRootDER: root.Public().DER, Threshold: 1, Roster: members}
	next := recovery.Policy{TrustRootDER: newRoot.Public().DER, Threshold: 1, Roster: members}
	selfSigned, err := recovery.SignPolicyReplacement(newRoot, id, current, next)
	if err != nil {
		t.Fatal(err)
	}
	otherChange, err := recovery.SignPolicyReplacement(root, id, next, current)
	if err != nil {
		t.Fatal(err)
	}
	for name, signature := range map[string][]byte{"unsigned": nil, "signed by the new root": selfSigned, "signed for another change": otherChange} {
		_, err := svc.ConfigureRecoveryPolicy(ctx, tenantA, succapi.RecoveryPolicyRequest{
			IdentityID: id, Threshold: 1, Roster: roster, TrustRootDER: newRoot.Public().DER, ReplacementSignature: signature,
		})
		if err == nil || !strings.Contains(err.Error(), "replacement_signature") {
			t.Fatalf("%s policy replacement: err=%v, want refusal", name, err)
		}
	}
	if kept, found, err := pcasstore.New(cs).GetRecoveryPolicy(ctx, tenantA, id); err != nil || !found || !bytes.Equal(kept.TrustRootDER, root.Public().DER) {
		t.Fatalf("policy after refused replacements: found=%t err=%v", found, err)
	}
	authorized, err := recovery.SignPolicyReplacement(root, id, current, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfigureRecoveryPolicy(ctx, tenantA, succapi.RecoveryPolicyRequest{
		IdentityID: id, Threshold: 1, Roster: roster, TrustRootDER: newRoot.Public().DER, ReplacementSignature: authorized,
	}); err != nil {
		t.Fatal(err)
	}
	if err := proj.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	got, found, err = pcasstore.New(cs).GetRecoveryPolicy(ctx, tenantA, id)
	if err != nil || !found || string(got.TrustRootDER) != string(newRoot.Public().DER) {
		t.Fatalf("delayed predecessor replaced newer policy: found=%t err=%v", found, err)
	}
}

// TestService_RecordAck_LedgerCountable: the concrete service appends a signed ack to
// the AN-2 ledger and the PCAS-10 quorum counts the ledger-sourced ack (acceptance 3).
// Skipped if an embedded event log cannot start in this environment.
func TestService_RecordAck_LedgerCountable(t *testing.T) {
	ctx := context.Background()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Skipf("embedded event log unavailable: %v", err)
	}
	defer func() { _ = log.Close() }()

	cs := openStorePCAS(t)
	svc := succapi.NewService(cs, log, nil)
	rpKey, _ := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	id := "spiffe://d/ackledger"

	roster, err := json.Marshal([]map[string]any{{"relying_party": "rp1", "public_der": rpKey.Public().DER}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfigureRetirementPolicy(ctx, tenantA, succapi.RetirementPolicyRequest{
		IdentityID: id, PredecessorEpoch: 1, Threshold: 1, Roster: roster,
	}); err != nil {
		t.Fatal(err)
	}
	// The active roster verifies the signed acknowledgment before it is recorded.
	sig, err := retirement.SignAck(rpKey, tenantA, id, 1, "rp1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RecordAck(ctx, tenantA, succapi.AckRequest{IdentityID: id, Epoch: 1, RelyingParty: "rp1", Signature: sig}); err != nil {
		t.Fatalf("RecordAck: %v", err)
	}

	// Replay the ledger and confirm the ack decodes as a valid RPAckV1.
	var found bool
	if err := log.Replay(ctx, 0, func(e events.Event) error {
		if e.Type != succession.TypeRPAck {
			return nil
		}
		p, derr := succession.Decode(e)
		if derr != nil {
			return derr
		}
		if ack, ok := p.(succession.RPAckV1); ok && ack.IdentityID == id && ack.Epoch == 1 && ack.RelyingParty == "rp1" && len(ack.AckSignature) > 0 {
			found = true
		}
		return nil
	}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !found {
		t.Fatal("recorded ack not found on the ledger as a well-formed RPAckV1")
	}
}

func TestServiceRecordAckRequiresActivePolicyAndVerifiedRosterMember(t *testing.T) {
	ctx := t.Context()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	cs := openStorePCAS(t)
	svc := succapi.NewService(cs, log, nil)
	rpKey, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	const identityID = "spiffe://qa.local/ack-admission"
	sig, err := retirement.SignAck(rpKey, tenantA, identityID, 1, "rp1")
	if err != nil {
		t.Fatal(err)
	}
	req := succapi.AckRequest{IdentityID: identityID, Epoch: 1, RelyingParty: "rp1", Signature: sig}
	before, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RecordAck(ctx, tenantA, req); err == nil {
		t.Fatal("ack without an active policy was recorded")
	}
	if after, err := log.LastSequence(ctx); err != nil || after != before {
		t.Fatalf("source head after a rejected ack = %d, err=%v, want %d", after, err, before)
	}
	roster, err := json.Marshal([]map[string]any{{"relying_party": "rp1", "public_der": rpKey.Public().DER}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfigureRetirementPolicy(ctx, tenantA, succapi.RetirementPolicyRequest{
		IdentityID: identityID, PredecessorEpoch: 1, Threshold: 1, Roster: roster,
	}); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []succapi.AckRequest{
		{IdentityID: identityID, Epoch: 1, RelyingParty: "other", Signature: sig},
		{IdentityID: identityID, Epoch: 1, RelyingParty: "rp1", Signature: []byte("invalid")},
		{IdentityID: identityID, Epoch: 1, RelyingParty: "rp1", Signature: make([]byte, 20<<10)},
	} {
		if _, err := svc.RecordAck(ctx, tenantA, changed); err == nil {
			t.Fatalf("unverified roster acknowledgment was recorded: relying_party=%q signature_bytes=%d", changed.RelyingParty, len(changed.Signature))
		}
	}
	if after, err := log.LastSequence(ctx); err != nil || after != before {
		t.Fatalf("source head after invalid acknowledgments = %d, err=%v, want %d", after, err, before)
	}
	first, err := svc.RecordAck(ctx, tenantA, req)
	if err != nil {
		t.Fatalf("verified roster acknowledgment: %v", err)
	}
	// N0269: a roster member's repeats resolve to the recorded event and do
	// not grow the ledger.
	head, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		fresh, err := retirement.SignAck(rpKey, tenantA, identityID, 1, "rp1")
		if err != nil {
			t.Fatal(err)
		}
		again, err := svc.RecordAck(ctx, tenantA, succapi.AckRequest{IdentityID: identityID, Epoch: 1, RelyingParty: "rp1", Signature: fresh})
		if err != nil || again.AckID != first.AckID {
			t.Fatalf("repeated acknowledgment = %q, err=%v, want the recorded %q", again.AckID, err, first.AckID)
		}
	}
	if after, err := log.LastSequence(ctx); err != nil || after != head {
		t.Fatalf("source head after repeated acknowledgments = %d, err=%v, want %d", after, err, head)
	}
}

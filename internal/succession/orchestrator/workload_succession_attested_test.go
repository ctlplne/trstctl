// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/agent"
	"trstctl.com/trstctl/internal/succession/minter"
	"trstctl.com/trstctl/internal/succession/orchestrator"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
)

// substitutingCustody is a control plane that has been taken over: it asks the real
// signer for a genuine successor but hands the orchestrator a key it holds itself.
type substitutingCustody struct {
	*signing.Client
	attacker crypto.Signer
}

func (c substitutingCustody) SignerForHandle(ctx context.Context, handle string) (crypto.Signer, error) {
	rs, err := c.Client.SignerForHandle(ctx, handle)
	if err != nil {
		return nil, err
	}
	return crypto.SignerFromDigestSigner(rs), nil
}

func (c substitutingCustody) GenerateKeyHandle(ctx context.Context, alg crypto.Algorithm, handle string) (crypto.Signer, error) {
	if _, err := c.Client.GenerateKeyHandle(ctx, alg, handle); err != nil {
		return nil, err
	}
	return c.attacker, nil
}

func (c substitutingCustody) AttestSuccessorKey(ctx context.Context, tenantID, identityID string, epoch uint64) (orchestrator.SuccessorKeyAttestation, error) {
	a, err := c.AttestPCASSuccessorKey(ctx, tenantID, identityID, epoch)
	return orchestrator.SuccessorKeyAttestation{Algorithm: a.Algorithm, PublicKeyDER: a.PublicKeyDER, Signature: a.Signature}, err
}

// TestN0071WorkloadHeldSuccessionNeedsTheSignersAttestation drives the workload-held
// co-sign through the real isolated signer server, the real co-sign gRPC transport
// and the real agent, with the signer's attestation key pinned on the agent. A
// control plane that substitutes a successor key it holds cannot get the agent to
// sign it, the failed attempts do not spend the independent approval, and the
// signer's attestation of its own successor key carries the genuine co-sign.
func TestN0071WorkloadHeldSuccessionNeedsTheSignersAttestation(t *testing.T) {
	ctx := context.Background()
	cs, err := corestore.Open(ctx, testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cs.Close)
	cs.WithExtraMigrations(pcasstore.MigrationsFS())
	if err := cs.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repo := pcasstore.New(cs)
	const identity = "spiffe://qa.local/workload/attested"
	const scope = "spiffe://qa.local"

	// The isolated signer, with its successor-attestation key provisioned the way an
	// operator does on the signer host; the agent pins the public half.
	svc := signing.NewServer()
	t.Cleanup(svc.Shutdown)
	pinned, err := svc.ProvisionPCASSuccessorAttestationKey()
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp(os.TempDir(), "n71")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	signerSock := filepath.Join(sockDir, "s.sock")
	serveCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	crypto.WarmWeakKeyChecks()
	go func() {
		_ = signing.ServeServerWithOptions(serveCtx, signerSock, svc, signing.ServeOptions{AllowInsecureDevNonLinux: runtime.GOOS != "linux"})
	}()
	client, err := signing.Dial(signerSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	for deadline := time.Now().Add(8 * time.Second); !client.Healthy(ctx); {
		if time.Now().After(deadline) {
			t.Fatal("signer did not become healthy")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The workload agent holds the predecessor key and serves co-sign.
	workloadKey, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	cosigner, err := agent.New(agent.Config{DeploymentScope: scope, IdentityID: identity, TenantID: tenantA, Signer: workloadKey,
		Approval:             minter.NewSignedTokenAuthorizerForCustody(authority.Public().DER, succession.PredecessorCustodyWorkload),
		SignerAttestationKey: pinned.DER})
	if err != nil {
		t.Fatal(err)
	}
	agentSock := filepath.Join(sockDir, "c.sock")
	lis, err := net.Listen("unix", agentSock)
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	agent.NewCoSignServer(cosigner).Register(gs)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	// Genesis anchors the workload's public key under the signer-held tenant root.
	rootRemote, err := client.GenerateKeyHandle(ctx, crypto.ECDSAP256, succession.TenantRootHandle(tenantA))
	if err != nil {
		t.Fatal(err)
	}
	root := crypto.SignerFromDigestSigner(rootRemote)
	genesis := succession.GenesisRecord{
		DeploymentScope: scope, IdentityID: identity, TenantID: tenantA, Algorithm: crypto.ECDSAP256,
		PublicKey: workloadKey.Public().DER, Epoch: 0, PredecessorCustody: succession.PredecessorCustodyWorkload,
	}
	digest, err := succession.GenesisDigest(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if genesis.TrustRootAtt, err = root.Sign(digest, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	if err := repo.PutGenesis(ctx, tenantA, pcasstore.GenesisAnchor{Genesis: genesis, TrustRootPublicDER: root.Public().DER, EventID: "n0071-genesis-ev", RequestID: "n0071-genesis-req"}); err != nil {
		t.Fatal(err)
	}

	approvalReq := signing.MintRequest{IdentityID: identity, TenantID: tenantA, DeploymentScope: scope,
		PredecessorHandle: succession.TenantKeyHandle(tenantA, identity, 0), TargetAlgorithm: crypto.ECDSAP384, PolicyRef: "policy:workload"}
	approvalPayload, err := json.Marshal(minter.AuthorizationToken{IdentityID: identity, TenantID: tenantA,
		PredecessorCustody: succession.PredecessorCustodyWorkload, TargetAlgorithm: crypto.ECDSAP384,
		ParamsDigest: minter.RequestParamsDigest(approvalReq), Nonce: "n0071-approval-1"})
	if err != nil {
		t.Fatal(err)
	}
	approval, err := minter.SignEnvelope(authority, approvalPayload)
	if err != nil {
		t.Fatal(err)
	}
	dialer := orchestrator.NewConfiguredWorkloadCoSigners([]orchestrator.WorkloadCoSignerEndpoint{{TenantID: tenantA, IdentityID: identity, Address: "unix:" + agentSock}})
	requestPayload := func(id string) []byte {
		b, _ := json.Marshal(map[string]any{
			"request_id": id, "identity_id": identity, "credential_type": "x509",
			"target_algorithm": string(crypto.ECDSAP384), "policy_ref": "policy:workload", "deployment_scope": scope,
			"predecessor_custody": "workload", "authorization": json.RawMessage(approval),
		})
		return b
	}

	// 1. A control plane that substitutes a successor key it holds: the orchestrator's
	//    own check stops it, and a client that skips that check is stopped by the agent.
	attacker, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	taken := orchestrator.NewSuccessionRequestWorker(orchestrator.New(cs, nil)).
		WithWorkloadCoSign(substitutingCustody{Client: client, attacker: attacker}, dialer)
	if err := taken.Handle(ctx, tenantA, requestPayload("n0071-substituted")); err == nil {
		t.Fatal("a substituted successor key was minted")
	}
	conn, err := grpc.NewClient("unix://"+agentSock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	remote := agent.NewRemoteCoSigner(conn)
	genuine, err := client.AttestPCASSuccessorKey(ctx, tenantA, identity, 1) // the signer holds the genuine epoch-1 key from the attempt above
	if err != nil {
		t.Fatalf("signer attestation of the genuine successor: %v", err)
	}
	now := time.Now().UTC()
	fields := succession.CommitmentFields{
		DeploymentScope: scope, IdentityID: identity, TenantID: tenantA, PredecessorEpoch: 0, Epoch: 1,
		PredecessorAlg: crypto.ECDSAP256, PredecessorPub: workloadKey.Public().DER, PolicyRef: "policy:workload",
		HashAlg: succession.HashAlgSHA256, NotBefore: now.Unix(), NotAfter: now.Add(24 * time.Hour).Unix(), CommitmentVersion: 2,
	}
	if _, err := agent.MintWorkloadHeldAuthorized(fields, remote, attacker, approval, genuine.Signature); !errors.Is(err, agent.ErrSuccessorAttestation) {
		t.Fatalf("agent signed an attacker-held successor under the genuine key's attestation: %v", err)
	}
	if _, err := agent.MintWorkloadHeldAuthorized(fields, remote, attacker, approval, nil); !errors.Is(err, agent.ErrSuccessorAttestation) {
		t.Fatalf("agent signed an unattested attacker-held successor: %v", err)
	}
	if chain, err := repo.FetchChain(ctx, tenantA, identity); err != nil || len(chain) != 0 {
		t.Fatalf("an attack left records: len=%d err=%v", len(chain), err)
	}

	// 2. The legitimate request: the signer's attestation of its own successor key
	//    carries the co-sign through the real transport, with the same approval the
	//    failed attacks did not spend. (The successor's possession signature that
	//    completes a record is a generic Sign on a custody handle, which the real
	//    signer refuses; that step is covered with software custody in
	//    TestWorkloadHeldSuccessionCoSignsThroughAgent.)
	fields.SuccessorAlg, fields.SuccessorPub = genuine.Algorithm, genuine.PublicKeyDER
	resp, err := remote.CoSign(agent.Request{Purpose: agent.Purpose, Fields: fields, Authorization: approval, SuccessorAttestation: genuine.Signature})
	if err != nil {
		t.Fatalf("legitimate co-sign with the signer's attestation: %v", err)
	}
	commitment, err := succession.Commit(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyMessage(workloadKey.Public().DER, commitment, resp.Signature); err != nil {
		t.Fatalf("co-signature does not verify: %v", err)
	}
	if err := succession.VerifySuccessorAttestation(pinned.DER, tenantA, identity, 1, genuine.Algorithm, genuine.PublicKeyDER, genuine.Signature); err != nil {
		t.Fatalf("attestation does not verify under the pinned key: %v", err)
	}
	// The approval is spent now: the same request with another commitment is refused.
	fields.NotAfter++
	if _, err := remote.CoSign(agent.Request{Purpose: agent.Purpose, Fields: fields, Authorization: approval, SuccessorAttestation: genuine.Signature}); !errors.Is(err, agent.ErrApproval) {
		t.Fatalf("spent approval accepted again: %v", err)
	}
}

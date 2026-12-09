// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	pcasstore "trstctl.com/trstctl/internal/succession/store"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/signing"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/minter"
	"trstctl.com/trstctl/internal/succession/orchestrator"
	"trstctl.com/trstctl/internal/succession/signerwiring"
)

// TestINT03_RequestWorker_EndToEnd is the INT-03 integration test: a queued
// "succeed identity X" request is turned into a real minted, recorded, published
// succession, over REAL Postgres and a REAL cross-process signer. It proves the
// full loop the audit found missing — request -> worker -> mint over the transport
// -> record + rp-publish + high-water in one transaction — plus multi-epoch chaining
// (the persisted successor becomes the next predecessor) and idempotency.
func TestINT03_RequestWorker_EndToEnd(t *testing.T) {
	ctx := context.Background()

	// Real core store + PCAS migrations (succession_records, identity_algorithm_epoch,
	// outbox).
	cs := workerDB.Open(t)

	// Real isolated signer with the production minter attached, over UDS. Its custody
	// resolves predecessors and PERSISTS successors under their per-epoch handles.
	client, authority := serveProductionSigner(t)

	const id = "spiffe://d/int03"

	// Onboard the genesis key INSIDE the signer under TenantKeyHandle(tenant,id,0). This is the
	// identity's epoch-0 key; the worker resolves it as the first predecessor.
	key, err := client.GenerateKeyHandle(ctx, crypto.ECDSAP256, succession.TenantKeyHandle(tenantA, id, 0))
	if err != nil {
		t.Fatalf("onboard genesis key: %v", err)
	}
	registerWorkerFixtureGenesis(t, cs, id, key.Public().DER)

	orch := orchestrator.New(cs, client) // *signing.Client is the remote minter (INT-01)
	worker := orchestrator.NewSuccessionRequestWorker(orch)

	// First succession (genesis -> epoch 1: P-256 -> P-384) driven by a queued request.
	firstPayload := reqPayload(t, authority, "req-1", id, crypto.ECDSAP384, 0)
	if err := worker.Handle(ctx, tenantA, firstPayload); err != nil {
		t.Fatalf("worker handle (epoch 1): %v", err)
	}
	assertRecord(t, cs, id, 1, 0)   // epoch 1, predecessor_epoch 0
	assertHighWater(t, cs, id, 1)   // serving high-water advanced
	assertPublished(t, cs, "req-1") // rp-publish outbox row written in the same txn

	// Second succession (epoch 1 -> epoch 2: P-384 -> P-521). The predecessor is
	// TenantKeyHandle(tenant,id,1), which the signer PERSISTED when it minted epoch 1 — proving
	// the successor survives and chains.
	if err := worker.Handle(ctx, tenantA, reqPayload(t, authority, "req-2", id, crypto.ECDSAP521, 1)); err != nil {
		t.Fatalf("worker handle (epoch 2): %v", err)
	}
	assertRecord(t, cs, id, 2, 1)
	assertHighWater(t, cs, id, 2)
	assertChainLen(t, cs, id, 2)

	// Idempotency: re-delivering req-1 mints nothing new (RunSuccession replays the
	// already-recorded record on the same key). The chain stays length 2.
	if err := worker.Handle(ctx, tenantA, firstPayload); err != nil {
		t.Fatalf("worker handle (idempotent re-delivery): %v", err)
	}
	assertChainLen(t, cs, id, 2)
}

// Worker tests inject a signed, public anchor as fixture state. The separate
// operator conformance test exercises registration through the real outbox.
func registerWorkerFixtureGenesis(t *testing.T, cs *corestore.Store, id string, identityPublicDER []byte) {
	t.Helper()
	root, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	genesis := succession.GenesisRecord{
		DeploymentScope: "spiffe://d", IdentityID: id, TenantID: tenantA,
		Algorithm: crypto.ECDSAP256, PublicKey: identityPublicDER, Epoch: 0,
	}
	digest, err := succession.GenesisDigest(genesis)
	if err != nil {
		t.Fatal(err)
	}
	genesis.TrustRootAtt, err = root.Sign(digest, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	if err := pcasstore.New(cs).PutGenesis(context.Background(), tenantA, pcasstore.GenesisAnchor{
		Genesis: genesis, TrustRootPublicDER: root.Public().DER,
		EventID: "fixture:" + id, RequestID: "fixture:" + id,
	}); err != nil {
		t.Fatal(err)
	}
}

func approveWorkerMint(t *testing.T, authority []byte, req signing.MintRequest, nonce string) []byte {
	t.Helper()
	payload, err := json.Marshal(minter.AuthorizationToken{
		IdentityID: req.IdentityID, TenantID: req.TenantID,
		PredecessorCustody:       "signer",
		AssertedPredecessorEpoch: req.AssertedPredecessorEpoch,
		TargetAlgorithm:          req.TargetAlgorithm, ParamsDigest: minter.RequestParamsDigest(req),
		Nonce: nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := crypto.SignEd25519(authority, payload)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := json.Marshal(struct {
		Payload json.RawMessage `json:"payload"`
		Sig     []byte          `json:"sig"`
	}{payload, signature})
	if err != nil {
		t.Fatal(err)
	}
	return approval
}

func reqPayload(t *testing.T, authority []byte, requestID, identityID string, alg crypto.Algorithm, predecessorEpoch uint64) []byte {
	t.Helper()
	var approval []byte
	if authority != nil {
		req := signing.MintRequest{
			IdentityID: identityID, TenantID: tenantA, DeploymentScope: "spiffe://d",
			PredecessorHandle:        succession.TenantKeyHandle(tenantA, identityID, predecessorEpoch),
			AssertedPredecessorEpoch: predecessorEpoch, TargetAlgorithm: alg, PolicyRef: "policy:1",
		}
		approval = approveWorkerMint(t, authority, req, requestID)
	}
	b, _ := json.Marshal(struct {
		RequestID       string          `json:"request_id"`
		IdentityID      string          `json:"identity_id"`
		TargetAlgorithm string          `json:"target_algorithm"`
		PolicyRef       string          `json:"policy_ref"`
		DeploymentScope string          `json:"deployment_scope"`
		Authorization   json.RawMessage `json:"authorization,omitempty"`
	}{RequestID: requestID, IdentityID: identityID, TargetAlgorithm: string(alg), PolicyRef: "policy:1", DeploymentScope: "spiffe://d", Authorization: approval})
	return b
}

func assertRecord(t *testing.T, cs *corestore.Store, id string, epoch, predEpoch uint64) {
	t.Helper()
	var e, pe uint64
	if err := cs.SystemPool().QueryRow(context.Background(),
		`SELECT epoch, predecessor_epoch FROM succession_records WHERE identity_id=$1 AND epoch=$2`,
		id, epoch).Scan(&e, &pe); err != nil {
		t.Fatalf("record epoch %d missing: %v", epoch, err)
	}
	if e != epoch || pe != predEpoch {
		t.Fatalf("record epochs = %d<-%d, want %d<-%d", e, pe, epoch, predEpoch)
	}
}

func assertHighWater(t *testing.T, cs *corestore.Store, id string, want uint64) {
	t.Helper()
	var hw uint64
	if err := cs.SystemPool().QueryRow(context.Background(),
		`SELECT epoch FROM identity_algorithm_epoch WHERE identity_id=$1`, id).Scan(&hw); err != nil {
		t.Fatalf("high-water missing: %v", err)
	}
	if hw != want {
		t.Fatalf("high-water = %d, want %d", hw, want)
	}
}

func assertPublished(t *testing.T, cs *corestore.Store, idempotencyKey string) {
	t.Helper()
	var dest string
	if err := cs.SystemPool().QueryRow(context.Background(),
		`SELECT destination FROM outbox WHERE idempotency_key=$1`, idempotencyKey).Scan(&dest); err != nil {
		t.Fatalf("rp-publish outbox row missing for %q: %v", idempotencyKey, err)
	}
	if dest != orchestrator.PublishDestination {
		t.Fatalf("outbox destination = %q, want %q", dest, orchestrator.PublishDestination)
	}
}

func assertChainLen(t *testing.T, cs *corestore.Store, id string, want int) {
	t.Helper()
	var n int
	if err := cs.SystemPool().QueryRow(context.Background(),
		`SELECT count(*) FROM succession_records WHERE identity_id=$1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != want {
		t.Fatalf("chain length = %d, want %d", n, want)
	}
}

// serveProductionSigner starts the shipped signer child with durable key custody
// and the operator's public approval authority. Only the test operator signs
// approvals. All succession and KEM private key operations go over its socket.
func serveProductionSigner(t *testing.T) (*signing.Client, []byte) {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "trstctl-signer")
	build := exec.CommandContext(t.Context(), "go", "install", "trstctl.com/trstctl/cmd/trstctl-signer")
	build.Env = append(os.Environ(), "GOBIN="+dir)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build signer: %v\n%s", err, output)
	}
	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secret.Wipe(private) })
	keys := filepath.Join(dir, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, signerwiring.DualControlAuthorityFile), public, 0o600); err != nil {
		t.Fatal(err)
	}
	// The platform UDS path bound can be shorter than t.TempDir plus a test name.
	socketDir, err := os.MkdirTemp("", "pcas-sgn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	args := []string{"--keystore", keys, "--kek", filepath.Join(dir, "kek"), "--auth-secret", filepath.Join(dir, "sign-auth")}
	if runtime.GOOS != "linux" {
		args = append(args, "--allow-insecure-dev-nonlinux")
	}
	client, stop, err := signing.StartChild(t.Context(), binary, filepath.Join(socketDir, "s.sock"), args...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return client, private
}

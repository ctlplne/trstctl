// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/orchestrator"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	succapi "trstctl.com/trstctl/internal/succession/api"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
)

// seedKEMIdentity gives identityID a verified genesis and, when head is above
// zero, that current epoch: a KEM rewrap is accepted only for such an identity
// and only from its current epoch (N0012).
func seedKEMIdentity(t *testing.T, cs *corestore.Store, identityID string, head uint64) {
	t.Helper()
	backend := crypto.NewSoftwareBackend()
	root, err := backend.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	key, err := backend.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	genesis := succession.GenesisRecord{
		DeploymentScope: "spiffe://d", IdentityID: identityID, TenantID: tenantA,
		Algorithm: crypto.ECDSAP256, PublicKey: key.Public().DER, Epoch: 0,
	}
	digest, err := succession.GenesisDigest(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if genesis.TrustRootAtt, err = root.Sign(digest, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	repo := pcasstore.New(cs)
	if err := repo.PutGenesis(context.Background(), tenantA, pcasstore.GenesisAnchor{
		Genesis: genesis, TrustRootPublicDER: root.Public().DER,
		EventID: "fixture:" + identityID, RequestID: "fixture:" + identityID,
	}); err != nil {
		t.Fatal(err)
	}
	if head > 0 {
		if err := repo.UpsertHighWater(context.Background(), tenantA, identityID, head); err != nil {
			t.Fatal(err)
		}
	}
}

// N0012: a KEM rewrap moves an identity one epoch, so the control plane takes
// it only for an identity with a verified genesis and only from the identity's
// current epoch.
func TestKEMRewrapNeedsAGenesisAndTheCurrentEpoch(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	svc := succapi.NewService(cs, log, orchestrator.NewOutbox(cs))
	request := func(identity string, epoch uint64, key string) error {
		_, err := svc.RequestKEMRewrap(ctx, tenantA, succapi.KEMRewrapRequest{
			IdentityID: identity, PredecessorEpoch: epoch, OperationID: key,
			SigningAlgorithm: string(crypto.ECDSAP384), KEMAlgorithm: "ML-KEM-768",
		})
		return err
	}
	if err := request("spiffe://n0012.test/unregistered", 0, "n0012-none"); err == nil || !strings.Contains(err.Error(), "no registered genesis") {
		t.Fatalf("a rewrap for an identity with no genesis: %v", err)
	}
	const identity = "spiffe://n0012.test/registered"
	seedKEMIdentity(t, cs, identity, 3)
	for _, epoch := range []uint64{0, 1, 4, 9} {
		if err := request(identity, epoch, "n0012-off"); err == nil || !strings.Contains(err.Error(), "current epoch 3") {
			t.Fatalf("a rewrap from epoch %d of an identity at epoch 3: %v", epoch, err)
		}
	}
	if err := request(identity, 3, "n0012-current"); err != nil {
		t.Fatalf("a rewrap from the current epoch: %v", err)
	}
	// One epoch behind is the retry of a rewrap that already moved the head.
	if err := request(identity, 2, "n0012-retry"); err != nil {
		t.Fatalf("a retry one epoch behind the head: %v", err)
	}
	huge := make([]byte, 64<<10+8)
	for i := range huge {
		huge[i] = ' '
	}
	huge[0], huge[len(huge)-1] = '{', '}'
	if _, err := svc.RequestKEMRewrap(ctx, tenantA, succapi.KEMRewrapRequest{
		IdentityID: identity, PredecessorEpoch: 3, OperationID: "n0012-huge", Authorization: huge,
		SigningAlgorithm: string(crypto.ECDSAP384), KEMAlgorithm: "ML-KEM-768",
	}); err == nil || !strings.Contains(err.Error(), "authorization") {
		t.Fatalf("an oversized authorization: %v", err)
	}
}

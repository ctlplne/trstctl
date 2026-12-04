// SPDX-License-Identifier: BUSL-1.1

package rpverify_test

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/rpverify"
	"trstctl.com/trstctl/internal/succession"
)

// N0067: a chain ending in a revocation tombstone is not a current posture.
func TestN0067VerifyRefusesRevokedChain(t *testing.T) {
	be := crypto.NewSoftwareBackend()
	g, _ := be.GenerateKey(crypto.ECDSAP256)
	k1, _ := be.GenerateKey(crypto.ECDSAP256)
	attest, _ := be.GenerateKey(crypto.ECDSAP256)
	const scope, id = "spiffe://d", "spiffe://d/id"
	genesis := succession.GenesisRecord{DeploymentScope: scope, IdentityID: id, TenantID: tenant,
		Algorithm: g.Algorithm(), PublicKey: g.Public().DER, Epoch: 0}
	root, _ := be.GenerateKey(crypto.ECDSAP256)
	gd, err := succession.GenesisDigest(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if genesis.TrustRootAtt, err = root.Sign(gd, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	f := succession.CommitmentFields{DeploymentScope: scope, IdentityID: id, TenantID: tenant,
		PredecessorEpoch: 0, Epoch: 1, PredecessorAlg: g.Algorithm(), PredecessorPub: g.Public().DER,
		SuccessorAlg: k1.Algorithm(), SuccessorPub: k1.Public().DER,
		HashAlg: succession.HashAlgSHA256, NotBefore: 1, NotAfter: 1000}
	c, err := succession.Commit(f)
	if err != nil {
		t.Fatal(err)
	}
	opts := crypto.SignOptions{Hash: crypto.SHA256}
	predAtt, _ := g.Sign(c, opts)
	poss, _ := k1.Sign(c, opts)
	rec := succession.SuccessionRecord{Fields: f, PredecessorAtt: predAtt,
		Possession: succession.PossessionProof{Kind: succession.ProofSuccessorSignature, Signature: poss}}
	revoc, err := succession.BuildRevocation(k1, scope, id, tenant, 1, 1, 1000, attest, "signer-1")
	if err != nil {
		t.Fatal(err)
	}
	in := rpverify.Input{TrustRootPubDER: root.Public().DER, Genesis: genesis, Chain: []succession.SuccessionRecord{rec}}
	if _, err := rpverify.Verify(in, nil, rpverify.Options{ExpectedTenant: tenant}); err != nil {
		t.Fatalf("live chain: %v", err)
	}
	in.Chain = append(in.Chain, revoc)
	if _, err := rpverify.Verify(in, nil, rpverify.Options{ExpectedTenant: tenant}); !errors.Is(err, rpverify.ErrRevoked) {
		t.Fatalf("revoked chain = %v, want ErrRevoked", err)
	}
}

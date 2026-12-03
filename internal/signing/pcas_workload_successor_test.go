// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/succession"
)

const (
	wsTenant   = "tenant-a"
	wsIdentity = "spiffe://d/workload"
)

// workloadSuccessorFixture is a signer holding a successor key at epoch 1 and a
// software predecessor key standing in for the workload agent.
type workloadSuccessorFixture struct {
	server      *signing.Server
	predecessor crypto.Signer
	fields      succession.CommitmentFields
}

func newWorkloadSuccessorFixture(t *testing.T) *workloadSuccessorFixture {
	t.Helper()
	s, _ := persistentServer(t)
	pred, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	succ, err := s.GenerateSuccessorKey(succession.TenantKeyHandle(wsTenant, wsIdentity, 1), crypto.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	return &workloadSuccessorFixture{server: s, predecessor: pred, fields: succession.CommitmentFields{
		DeploymentScope: "spiffe://d", IdentityID: wsIdentity, TenantID: wsTenant, PredecessorEpoch: 0, Epoch: 1,
		PredecessorAlg: crypto.ECDSAP256, PredecessorPub: pred.Public().DER,
		SuccessorAlg: succ.Algorithm(), SuccessorPub: succ.Public().DER,
		PolicyRef: "policy:workload", HashAlg: succession.HashAlgSHA256,
		NotBefore: now.Unix(), NotAfter: now.Add(24 * time.Hour).Unix(), CommitmentVersion: 2,
	}}
}

// coSign is what the workload agent does: sign the commitment with the predecessor key.
func (f *workloadSuccessorFixture) coSign(t *testing.T, fields succession.CommitmentFields) []byte {
	t.Helper()
	commitment, err := succession.Commit(fields)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := f.predecessor.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func workloadSuccessorRequest(fields succession.CommitmentFields, coSignature []byte) *signerpb.SignPCASWorkloadHeldSuccessorRequest {
	return &signerpb.SignPCASWorkloadHeldSuccessorRequest{
		Fields: &signerpb.PCASWorkloadHeldFields{
			DeploymentScope: fields.DeploymentScope, IdentityId: fields.IdentityID, TenantId: fields.TenantID,
			PredecessorEpoch: fields.PredecessorEpoch, Epoch: fields.Epoch,
			PredecessorAlgorithm: string(fields.PredecessorAlg), PredecessorPublicKey: fields.PredecessorPub,
			SuccessorAlgorithm: string(fields.SuccessorAlg), SuccessorPublicKey: fields.SuccessorPub,
			PolicyRef: fields.PolicyRef, HashAlg: fields.HashAlg,
			NotBefore: fields.NotBefore, NotAfter: fields.NotAfter, CommitmentVersion: fields.CommitmentVersion,
		},
		PredecessorCosignature: coSignature,
	}
}

func (f *workloadSuccessorFixture) call(fields succession.CommitmentFields, coSignature []byte) ([]byte, error) {
	resp, err := f.server.SignPCASWorkloadHeldSuccessor(context.Background(), workloadSuccessorRequest(fields, coSignature))
	if err != nil {
		return nil, err
	}
	return resp.GetSignature(), nil
}

func requireWorkloadRefusal(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("%s = %v, want %s", what, err, want)
	}
}

// TestWorkloadHeldSuccessorSignsOnlyTheRebuiltCommitment: the successor's
// possession signature verifies over the commitment the verifier rebuilds, and the
// generic Sign RPC still refuses the same custody handle.
func TestWorkloadHeldSuccessorSignsOnlyTheRebuiltCommitment(t *testing.T) {
	f := newWorkloadSuccessorFixture(t)
	sig, err := f.call(f.fields, f.coSign(t, f.fields))
	if err != nil {
		t.Fatalf("genuine request: %v", err)
	}
	rec := succession.SuccessionRecord{Fields: f.fields, Possession: succession.PossessionProof{Kind: succession.ProofSuccessorSignature, Signature: sig}}
	commitment, err := succession.Commit(rec.Fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyAlgorithmMessage(crypto.PublicKey{Algorithm: f.fields.SuccessorAlg, DER: f.fields.SuccessorPub}, commitment, sig); err != nil {
		t.Fatalf("possession signature does not verify over the rebuilt commitment: %v", err)
	}
	handle := &signerpb.KeyHandle{Id: succession.TenantKeyHandle(wsTenant, wsIdentity, 1)}
	_, err = f.server.Sign(context.Background(), &signerpb.SignRequest{Handle: handle, Digest: make([]byte, 32), Hash: signerpb.Hash_HASH_SHA256})
	requireWorkloadRefusal(t, "generic Sign on the successor handle", err, codes.FailedPrecondition)
}

// TestWorkloadHeldSuccessorRefusesWrongCoSignature: a co-signature over any other
// commitment, from any other key, or garbage, gets no possession signature.
func TestWorkloadHeldSuccessorRefusesWrongCoSignature(t *testing.T) {
	f := newWorkloadSuccessorFixture(t)
	other := f.fields
	other.PolicyRef = "policy:other"
	stranger, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := succession.Commit(f.fields)
	if err != nil {
		t.Fatal(err)
	}
	strangerSig, err := stranger.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	for name, sig := range map[string][]byte{
		"co-signature over another commitment": f.coSign(t, other),
		"co-signature by another key":          strangerSig,
		"garbage":                              []byte("not a signature"),
	} {
		_, err := f.call(f.fields, sig)
		requireWorkloadRefusal(t, name, err, codes.PermissionDenied)
	}
	_, err = f.call(f.fields, nil)
	requireWorkloadRefusal(t, "no co-signature", err, codes.InvalidArgument)
}

// TestWorkloadHeldSuccessorRefusesAKeyTheSignerDoesNotHold: the successor key named
// in the fields must be the key held at the handle the signer derives.
func TestWorkloadHeldSuccessorRefusesAKeyTheSignerDoesNotHold(t *testing.T) {
	f := newWorkloadSuccessorFixture(t)
	attacker, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	foreign := f.fields
	foreign.SuccessorPub = attacker.Public().DER
	_, err = f.call(foreign, f.coSign(t, foreign))
	requireWorkloadRefusal(t, "a successor key the signer does not hold", err, codes.FailedPrecondition)

	wrongAlg := f.fields
	wrongAlg.SuccessorAlg = crypto.ECDSAP256
	_, err = f.call(wrongAlg, f.coSign(t, wrongAlg))
	requireWorkloadRefusal(t, "the held key under another algorithm", err, codes.FailedPrecondition)

	// Another tenant or identity derives another handle, where nothing is held.
	for name, mutate := range map[string]func(*succession.CommitmentFields){
		"other tenant":   func(c *succession.CommitmentFields) { c.TenantID = "tenant-b" },
		"other identity": func(c *succession.CommitmentFields) { c.IdentityID = "spiffe://d/other" },
	} {
		other := f.fields
		mutate(&other)
		_, err = f.call(other, f.coSign(t, other))
		requireWorkloadRefusal(t, name, err, codes.FailedPrecondition)
	}
}

// TestWorkloadHeldSuccessorRefusesWrongEpoch: the epoch must be the predecessor
// epoch plus one, and the key must be the one held for that epoch.
func TestWorkloadHeldSuccessorRefusesWrongEpoch(t *testing.T) {
	f := newWorkloadSuccessorFixture(t)
	// A held key at epoch 2 whose commitment claims epoch 0 as predecessor: every
	// other check passes, so only the epoch rule refuses it.
	skip, err := f.server.GenerateSuccessorKey(succession.TenantKeyHandle(wsTenant, wsIdentity, 2), crypto.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	jump := f.fields
	jump.Epoch, jump.SuccessorAlg, jump.SuccessorPub = 2, skip.Algorithm(), skip.Public().DER
	_, err = f.call(jump, f.coSign(t, jump))
	requireWorkloadRefusal(t, "a skipped epoch with a held key and a valid co-signature", err, codes.FailedPrecondition)
	for name, mutate := range map[string]func(*succession.CommitmentFields){
		"epoch skips ahead":      func(c *succession.CommitmentFields) { c.Epoch = 2 },
		"epoch repeats":          func(c *succession.CommitmentFields) { c.PredecessorEpoch = 1 },
		"epoch zero":             func(c *succession.CommitmentFields) { c.Epoch = 0 },
		"predecessor ahead":      func(c *succession.CommitmentFields) { c.PredecessorEpoch = 5 },
		"epoch with no held key": func(c *succession.CommitmentFields) { c.PredecessorEpoch, c.Epoch = 1, 2 },
	} {
		bad := f.fields
		mutate(&bad)
		_, err := f.call(bad, f.coSign(t, bad))
		requireWorkloadRefusal(t, name, err, codes.FailedPrecondition)
	}
}

// TestWorkloadHeldSuccessorRefusesNonCustodyOrRevokedKeys: only a held, live
// succession custody key signs.
func TestWorkloadHeldSuccessorRefusesNonCustodyOrRevokedKeys(t *testing.T) {
	f := newWorkloadSuccessorFixture(t)

	plain := newWorkloadSuccessorFixture(t)
	pub, err := plain.server.InsertPlainKeyForTest(succession.TenantKeyHandle(wsTenant, "spiffe://d/plain", 1), crypto.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	notCustody := plain.fields
	notCustody.IdentityID = "spiffe://d/plain"
	notCustody.SuccessorAlg, notCustody.SuccessorPub = pub.Algorithm, pub.DER
	_, err = plain.call(notCustody, plain.coSign(t, notCustody))
	requireWorkloadRefusal(t, "a key that is not a succession custody key", err, codes.FailedPrecondition)

	if _, err := f.call(f.fields, f.coSign(t, f.fields)); err != nil {
		t.Fatalf("before revocation: %v", err)
	}
	if _, err := f.server.RevokeKey(context.Background(), &signerpb.RevokeKeyRequest{
		Handle: &signerpb.KeyHandle{Id: succession.TenantKeyHandle(wsTenant, wsIdentity, 1)}, OperationId: "op", Reason: "key_compromise"}); err != nil {
		t.Fatal(err)
	}
	_, err = f.call(f.fields, f.coSign(t, f.fields))
	requireWorkloadRefusal(t, "a revoked successor key", err, codes.FailedPrecondition)
}

// TestWorkloadHeldSuccessorRefusesMalformedStructure: the shared structural check
// the agent applies runs here too, and an incomplete request is refused outright.
func TestWorkloadHeldSuccessorRefusesMalformedStructure(t *testing.T) {
	f := newWorkloadSuccessorFixture(t)
	for name, mutate := range map[string]func(*succession.CommitmentFields){
		"commitment version 1": func(c *succession.CommitmentFields) { c.CommitmentVersion = 1 },
		"commitment version 0": func(c *succession.CommitmentFields) { c.CommitmentVersion = 0 },
		"hash algorithm":       func(c *succession.CommitmentFields) { c.HashAlg = "sha1" },
		"empty window":         func(c *succession.CommitmentFields) { c.NotAfter = c.NotBefore },
		"window too long": func(c *succession.CommitmentFields) {
			c.NotAfter = c.NotBefore + int64(succession.WorkloadMaxValidity/time.Second) + 1
		},
	} {
		bad := f.fields
		mutate(&bad)
		// Co-sign what can be committed so only the structure is wrong.
		var sig []byte
		if commitment, err := succession.Commit(bad); err == nil {
			sig, _ = f.predecessor.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
		} else {
			sig = []byte("x")
		}
		_, err := f.call(bad, sig)
		requireWorkloadRefusal(t, name, err, codes.FailedPrecondition)
	}
	for name, req := range map[string]*signerpb.SignPCASWorkloadHeldSuccessorRequest{
		"nil request": nil,
		"no fields":   {PredecessorCosignature: []byte("x")},
		"no tenant":   {Fields: &signerpb.PCASWorkloadHeldFields{IdentityId: "i"}, PredecessorCosignature: []byte("x")},
	} {
		_, err := f.server.SignPCASWorkloadHeldSuccessor(context.Background(), req)
		requireWorkloadRefusal(t, name, err, codes.InvalidArgument)
	}
}

// TestWorkloadHeldSuccessorPinsThePredecessorFromEpochTwo: past the first
// succession the predecessor is a key this signer held, and the fields must name it.
func TestWorkloadHeldSuccessorPinsThePredecessorFromEpochTwo(t *testing.T) {
	f := newWorkloadSuccessorFixture(t)
	held, err := f.server.GenerateSuccessorKey(succession.TenantKeyHandle(wsTenant, wsIdentity, 2), crypto.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	// The predecessor named in the fields is a key this process controls, not the
	// key held at epoch 1, so the co-signature verifies but the pin refuses.
	fields := f.fields
	fields.PredecessorEpoch, fields.Epoch = 1, 2
	fields.SuccessorAlg, fields.SuccessorPub = held.Algorithm(), held.Public().DER
	_, err = f.call(fields, f.coSign(t, fields))
	requireWorkloadRefusal(t, "a predecessor key other than the one held for the previous epoch", err, codes.FailedPrecondition)
}

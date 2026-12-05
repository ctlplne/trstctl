// SPDX-License-Identifier: BUSL-1.1

package signerwiring_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/pqc"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/kem"
	"trstctl.com/trstctl/internal/succession/kemcustody"
	"trstctl.com/trstctl/internal/succession/minter"
	"trstctl.com/trstctl/internal/succession/signerwiring"
)

// CR-188: the paired KEM ceremony must make a valid record with private keys
// held in signer custody, while the paired signing handle refuses generic Sign.
// A lost RPC response can retry after restart without minting a new key.
func TestCR188PairedKEMTypedCeremonySurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	const identity = "spiffe://example.test/kem"
	tenant := uuid.NewString()
	request := signing.PairedKEMMintRequest{
		TenantID: tenant, IdentityID: identity, RequestID: uuid.NewString(),
		PredecessorEpoch: 0, SigningAlgorithm: crypto.ECDSAP256,
		KEMAlgorithm: pqc.KEMAlgorithmToProto(pqc.MLKEM768),
	}
	// N0012: the paired mint needs the same approval as an ordinary succession.
	authority := approvalAuthority(t)
	approve := func(r signing.PairedKEMMintRequest, nonce string) []byte {
		return approveMint(t, authority, minter.PairedKEMGateRequest(r.TenantID, r.IdentityID, r.RequestID,
			r.PredecessorEpoch, r.SigningAlgorithm, string(pqc.MLKEM768)), nonce)
	}
	newSigner := func() (*signing.Server, *signing.Client) {
		t.Helper()
		m, err := signerwiring.NewProductionMinter(signerwiring.Config{
			FloorDir: filepath.Join(dir, "keys"), JournalWrapper: wrapper,
			DualControlAuthorityPubDER: authority.Public().DER,
		})
		if err != nil {
			t.Fatal(err)
		}
		kems, err := kemcustody.NewStore(filepath.Join(dir, "keys"), wrapper)
		if err != nil {
			t.Fatal(err)
		}
		svc, err := signing.NewPersistentServer(signing.NewKeyStore(filepath.Join(dir, "keys"), wrapper),
			signing.WithKEMCustody(kems), signing.WithSuccessionMinter(m))
		if err != nil {
			t.Fatal(err)
		}
		return svc, serveSigner(t, svc)
	}
	first, client := newSigner()
	t.Cleanup(first.Shutdown)
	predHandle := succession.TenantKeyHandle(tenant, identity, 0)
	pred, err := first.GenerateSuccessorKey(predHandle, crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	// No approval, an approval for another request, and an epoch that is not
	// the identity's current one are all refused before any key is made.
	if _, err := client.MintPairedKEM(context.Background(), request); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("a paired mint with no approval = %v, want a refusal", err)
	}
	other := request
	other.RequestID = uuid.NewString()
	request.Authorization = approve(other, "n-other")
	if _, err := client.MintPairedKEM(context.Background(), request); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("a paired mint with another request's approval = %v, want a refusal", err)
	}
	ahead := request
	ahead.PredecessorEpoch = 1
	ahead.Authorization = approve(ahead, "n-ahead")
	if _, err := client.MintPairedKEM(context.Background(), ahead); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("a paired mint from an epoch that is not current = %v, want a refusal", err)
	}
	if _, err := first.ResolvePredecessor(succession.TenantKeyHandle(tenant, identity, 1)); status.Code(err) != codes.NotFound {
		t.Fatalf("a refused paired mint left a successor key behind: %v", err)
	}
	request.Authorization = approve(request, "n-1")
	encoded, err := client.MintPairedKEM(context.Background(), request)
	if err != nil {
		t.Fatalf("typed mint over signer socket: %v", err)
	}
	// The epoch is taken: a second, separately approved rewrap of the same
	// epoch is refused, and so is replaying the first one's spent approval
	// under a new request.
	second0 := request
	second0.RequestID = uuid.NewString()
	second0.Authorization = approve(second0, "n-2")
	if _, err := client.MintPairedKEM(context.Background(), second0); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("a second paired mint of the same epoch = %v, want a refusal", err)
	}
	var record kem.PairedRecord
	if err := json.Unmarshal(encoded, &record); err != nil {
		t.Fatal(err)
	}
	if err := kem.VerifyPaired(record); err != nil {
		t.Fatalf("public paired record: %v", err)
	}
	if !bytes.Equal(record.Base.Fields.PredecessorPub, pred.Public().DER) ||
		record.Base.Fields.Epoch != 1 || record.Base.Fields.PolicyRef != "pcas:kem-rewrap:"+request.RequestID {
		t.Fatal("paired commitment does not bind the held predecessor, epoch and request")
	}
	first.Shutdown()
	second, restarted := newSigner()
	t.Cleanup(second.Shutdown)
	retried, err := restarted.MintPairedKEM(context.Background(), request)
	if err != nil {
		t.Fatalf("typed retry after signer restart: %v", err)
	}
	var replay kem.PairedRecord
	if err := json.Unmarshal(retried, &replay); err != nil {
		t.Fatal(err)
	}
	if err := kem.VerifyPaired(replay); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replay.Base.Fields.SuccessorPub, record.Base.Fields.SuccessorPub) || !bytes.Equal(replay.KEMPub, record.KEMPub) {
		t.Fatal("retry replaced a signer-held paired key")
	}
	if !bytes.Equal(retried, encoded) {
		t.Fatal("the retry was not answered with the journaled record")
	}
	// The sealed floor moved with the paired mint, so the next paired mint
	// starts from epoch 1 and the old epoch stays closed after the restart.
	next := request
	next.RequestID, next.PredecessorEpoch = uuid.NewString(), 1
	next.Authorization = approve(next, "n-3")
	if _, err := restarted.MintPairedKEM(context.Background(), next); err != nil {
		t.Fatalf("paired mint from the advanced epoch: %v", err)
	}
	stale := request
	stale.RequestID = uuid.NewString()
	stale.Authorization = approve(stale, "n-4")
	if _, err := restarted.MintPairedKEM(context.Background(), stale); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("a paired mint from a passed epoch = %v, want a refusal", err)
	}
	remote, err := restarted.SignerForHandle(context.Background(), succession.TenantKeyHandle(tenant, identity, 1))
	if err != nil {
		t.Fatal(err)
	}
	_, err = remote.SignDigest(crypto.SHA256Sum([]byte("attacker digest")), crypto.SignOptions{Hash: crypto.SHA256})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("paired successor generic Sign available after restart: %v", err)
	}
	// The floor stands at epoch 2 after the second paired mint; a recovery
	// preparation there would make a second key for a settled epoch (C0514).
	if _, err := restarted.PrepareRecoverySuccessor(context.Background(), signing.RecoveryPrepareRequest{
		TenantID: tenant, IdentityID: identity, Epoch: 2, Algorithm: crypto.ECDSAP256,
		DeploymentScope: "spiffe://example.test", RequestID: uuid.NewString(),
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("recovery preparation at a settled epoch = %v, want a refusal", err)
	}
	prepared, err := restarted.PrepareRecoverySuccessor(context.Background(), signing.RecoveryPrepareRequest{
		TenantID: tenant, IdentityID: identity, Epoch: 3, Algorithm: crypto.ECDSAP256,
		DeploymentScope: "spiffe://example.test", RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("typed recovery preparation: %v", err)
	}
	var receipt succession.RecoverySuccessorPreparedV1
	if err := json.Unmarshal(prepared, &receipt); err != nil {
		t.Fatal(err)
	}
	if err := succession.VerifyRecoverySuccessorPrepared(receipt); err != nil {
		t.Fatalf("typed recovery receipt: %v", err)
	}
	// C0030: the receipt carries the signer's own attestation, made with a
	// custody-only key no request can sign with. A key made outside the signer
	// can sign its own receipt but cannot obtain that attestation.
	attestor, err := restarted.SignerForHandle(context.Background(), succession.RecoveryAttestationHandle)
	if err != nil {
		t.Fatalf("signer attestation key readback: %v", err)
	}
	if err := succession.VerifyRecoverySuccessorAttestation(receipt, attestor.Public().DER); err != nil {
		t.Fatalf("signer attestation over its own receipt: %v", err)
	}
	_, err = attestor.SignDigest(crypto.SHA256Sum([]byte("attacker digest")), crypto.SignOptions{Hash: crypto.SHA256})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("attestation key generic Sign available: %v", err)
	}
	outside, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	forged := receipt
	forged.PublicKeyDER, forged.AttestationSignature = outside.Public().DER, nil
	message, err := succession.RecoverySuccessorSigningMessage(forged)
	if err != nil {
		t.Fatal(err)
	}
	if forged.SignerSignature, err = outside.Sign(message, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	if err := succession.VerifyRecoverySuccessorPrepared(forged); err != nil {
		t.Fatalf("an outside key can still sign its own receipt: %v", err)
	}
	if err := succession.VerifyRecoverySuccessorAttestation(forged, attestor.Public().DER); err == nil {
		t.Fatal("a self-signed receipt for an outside key passed as signer-attested")
	}
	forged.AttestationSignature = receipt.AttestationSignature
	if err := succession.VerifyRecoverySuccessorAttestation(forged, attestor.Public().DER); err == nil {
		t.Fatal("an attestation for the signer's key verified for an outside key")
	}
	recoveryKey, err := restarted.SignerForHandle(context.Background(), receipt.Handle)
	if err != nil {
		t.Fatal(err)
	}
	_, err = recoveryKey.SignDigest(crypto.SHA256Sum([]byte("attacker digest")), crypto.SignOptions{Hash: crypto.SHA256})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("recovery successor generic Sign available: %v", err)
	}
}

// A recovery preparation is not an approval (N0273). Its successor is held
// under the recovery handle, so the identity's approved succession of the same
// epoch still generates its own key at the epoch handle, and a legacy read-back
// of the epoch handle never generates a key there.
func TestN0273RecoveryPreparationDoesNotOccupyTheEpochHandle(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	const identity = "spiffe://example.test/n0273"
	tenant := uuid.NewString()
	authority := approvalAuthority(t)
	m, err := signerwiring.NewProductionMinter(signerwiring.Config{
		FloorDir: filepath.Join(dir, "keys"), JournalWrapper: wrapper,
		DualControlAuthorityPubDER: authority.Public().DER,
	})
	if err != nil {
		t.Fatal(err)
	}
	kems, err := kemcustody.NewStore(filepath.Join(dir, "keys"), wrapper)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := signing.NewPersistentServer(signing.NewKeyStore(filepath.Join(dir, "keys"), wrapper),
		signing.WithKEMCustody(kems), signing.WithSuccessionMinter(m))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Shutdown)
	client := serveSigner(t, svc)
	if _, err := svc.GenerateSuccessorKey(succession.TenantKeyHandle(tenant, identity, 0), crypto.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// The squat: a certs:write holder prepares a recovery successor for epoch 1
	// at another algorithm, with no approval.
	encoded, err := client.PrepareRecoverySuccessor(ctx, signing.RecoveryPrepareRequest{
		TenantID: tenant, IdentityID: identity, Epoch: 1, Algorithm: crypto.ECDSAP384,
		DeploymentScope: "spiffe://example.test", RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("recovery preparation: %v", err)
	}
	var receipt succession.RecoverySuccessorPreparedV1
	if err := json.Unmarshal(encoded, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Handle != succession.TenantRecoveryKeyHandle(tenant, identity, 1) {
		t.Fatalf("prepared handle = %q, want the recovery handle", receipt.Handle)
	}
	if err := succession.VerifyRecoverySuccessorPrepared(receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ResolvePredecessor(succession.TenantKeyHandle(tenant, identity, 1)); status.Code(err) != codes.NotFound {
		t.Fatalf("a recovery preparation occupied the epoch handle: %v", err)
	}
	// A legacy read-back names the epoch handle and never generates there.
	if _, err := client.PrepareRecoverySuccessor(ctx, signing.RecoveryPrepareRequest{
		TenantID: tenant, IdentityID: identity, Epoch: 1, Algorithm: crypto.ECDSAP384,
		DeploymentScope: "spiffe://example.test", RequestID: receipt.RequestID, EpochHandle: true,
	}); err == nil {
		t.Fatal("a legacy read-back answered with no key at the epoch handle")
	}
	if _, err := svc.ResolvePredecessor(succession.TenantKeyHandle(tenant, identity, 1)); status.Code(err) != codes.NotFound {
		t.Fatalf("a legacy read-back generated a key at the epoch handle: %v", err)
	}
	// The approved succession of the same epoch, at its own algorithm, completes.
	request := signing.PairedKEMMintRequest{
		TenantID: tenant, IdentityID: identity, RequestID: uuid.NewString(),
		PredecessorEpoch: 0, SigningAlgorithm: crypto.ECDSAP256,
		KEMAlgorithm: pqc.KEMAlgorithmToProto(pqc.MLKEM768),
	}
	request.Authorization = approveMint(t, authority, minter.PairedKEMGateRequest(request.TenantID, request.IdentityID,
		request.RequestID, request.PredecessorEpoch, request.SigningAlgorithm, string(pqc.MLKEM768)), "n0273-1")
	minted, err := client.MintPairedKEM(ctx, request)
	if err != nil {
		t.Fatalf("approved succession after a recovery preparation: %v", err)
	}
	var record kem.PairedRecord
	if err := json.Unmarshal(minted, &record); err != nil {
		t.Fatal(err)
	}
	if record.Base.Fields.SuccessorAlg != crypto.ECDSAP256 || bytes.Equal(record.Base.Fields.SuccessorPub, receipt.PublicKeyDER) {
		t.Fatal("the approved succession took the prepared recovery key")
	}
}

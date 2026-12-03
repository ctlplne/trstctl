// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/recovery"
)

func TestOfflinePCASRecoveryDistinctCustodiansAndExactSuccessor(t *testing.T) {
	dir := t.TempDir()
	key := func(id string) (string, recovery.Approver) {
		t.Helper()
		priv := filepath.Join(dir, id+".key")
		pub := filepath.Join(dir, id+".json")
		if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "keygen", ID: id, PrivateOut: priv, PublicOut: pub}); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(priv)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private key must be owner-only: %v", err)
		}
		var approver recovery.Approver
		readTestJSON(t, pub, &approver)
		if approver.ID != id || len(approver.PubDER) == 0 {
			t.Fatalf("public roster entry not bound to ID %q", id)
		}
		return priv, approver
	}
	rootKey, root := key("root")
	aKey, a := key("custodian-a")
	bKey, b := key("custodian-b")
	policyPath := filepath.Join(dir, "policy.json")
	policy := pcasOfflinePolicy{IdentityID: "identity-1", Threshold: 2, Roster: []recovery.Approver{a, b}, TrustRootDER: root.PubDER}
	writeTestJSON(t, policyPath, policy)
	chainPath := filepath.Join(dir, "chain.json")
	rootRaw, err := os.ReadFile(rootKey) // #nosec G304 -- path is under t.TempDir from this test's keygen (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(rootRaw)
	if block == nil {
		t.Fatal("keygen did not write PKCS#8 PEM")
	}
	rootSigner, err := crypto.NewLockedSignerFromPKCS8(crypto.ECDSAP384, block.Bytes)
	secret.Wipe(rootRaw)
	secret.Wipe(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	defer rootSigner.Destroy()
	genesis := succession.GenesisRecord{IdentityID: "identity-1", TenantID: "tenant-1", DeploymentScope: "qa-scope",
		Algorithm: crypto.ECDSAP384, PublicKey: root.PubDER, Epoch: 0}
	digest, err := succession.GenesisDigest(genesis)
	if err != nil {
		t.Fatal(err)
	}
	genesis.TrustRootAtt, err = crypto.SignMessage(rootSigner, digest)
	if err != nil {
		t.Fatal(err)
	}
	writeTestJSON(t, chainPath, map[string]any{"identity_id": "identity-1", "genesis": genesis,
		"trust_root_public_der": root.PubDER, "records": [][]byte{}, "count": 0})
	successorPath := filepath.Join(dir, "successor.json")
	prepared := succession.RecoverySuccessorPreparedV1{TenantID: "tenant-1", IdentityID: "identity-1",
		DeploymentScope: "qa-scope", Epoch: 1, Algorithm: "ECDSA-P384", PublicKeyDER: root.PubDER,
		Handle: succession.TenantKeyHandle("tenant-1", "identity-1", 1), RequestID: "prepare-1"}
	message, err := succession.RecoverySuccessorSigningMessage(prepared)
	if err != nil {
		t.Fatal(err)
	}
	prepared.SignerSignature, err = crypto.SignMessage(rootSigner, message)
	if err != nil {
		t.Fatal(err)
	}
	// The signer's receipt attestation key, pinned by custodians from the
	// signer host. The test stands in for the signer.
	attestKey, err := crypto.NewSoftwareBackend().GenerateKey(succession.RecoveryAttestationAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	attestPath := filepath.Join(dir, "signer-attestation.json")
	writeTestJSON(t, attestPath, recovery.Approver{ID: "signer-recovery-attestation", PubDER: attestKey.Public().DER})
	attested, err := succession.RecoverySuccessorAttestationMessage(prepared)
	if err != nil {
		t.Fatal(err)
	}
	prepared.AttestationAlgorithm = string(succession.RecoveryAttestationAlgorithm)
	prepared.AttestationPublicKeyDER = attestKey.Public().DER
	prepared.AttestationSignature, err = attestKey.Sign(attested, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	writeTestJSON(t, successorPath, map[string]any{
		"tenant_id": prepared.TenantID, "identity_id": prepared.IdentityID,
		"deployment_scope": prepared.DeploymentScope, "epoch": prepared.Epoch,
		"algorithm": prepared.Algorithm, "public_key_der": prepared.PublicKeyDER, "handle": prepared.Handle,
		"request_id": prepared.RequestID, "signer_signature": prepared.SignerSignature,
		"event_id":              succession.RecoverySuccessorEventID("tenant-1", "identity-1", 1),
		"attestation_algorithm": prepared.AttestationAlgorithm, "attestation_public_key_der": prepared.AttestationPublicKeyDER,
		"attestation_signature": prepared.AttestationSignature,
	})
	statementPath := filepath.Join(dir, "statement.json")
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "statement", ChainFile: chainPath, SuccessorFile: successorPath,
		PinnedRootFile: filepath.Join(dir, "root.json"), PinnedAttestationFile: attestPath, Nonce: "incident-unique-1", Output: statementPath}); err != nil {
		t.Fatal(err)
	}
	var statement recovery.RecoveryStatement
	readTestJSON(t, statementPath, &statement)
	if statement.TenantID != "tenant-1" || statement.IdentityID != "identity-1" || statement.Epoch != 1 || statement.Nonce != "incident-unique-1" {
		t.Fatalf("statement did not bind the live public artifacts: %+v", statement)
	}
	rosterPath := filepath.Join(dir, "roster-sig.json")
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "roster", PolicyFile: policyPath, PrivateKey: rootKey, Output: rosterPath}); err != nil {
		t.Fatal(err)
	}
	// C0185: only the current trust root can authorize a different policy.
	nextPolicy := policy
	nextPolicy.Threshold = 1
	nextPath := filepath.Join(dir, "next-policy.json")
	writeTestJSON(t, nextPath, nextPolicy)
	replacementPath := filepath.Join(dir, "replacement.json")
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "replace", CurrentPolicyFile: policyPath, PolicyFile: nextPath,
		PrivateKey: aKey, Output: filepath.Join(dir, "refused.json")}); err == nil {
		t.Fatal("a custodian key signed a policy replacement; only the current root may")
	}
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "replace", CurrentPolicyFile: policyPath, PolicyFile: nextPath,
		PrivateKey: rootKey, Output: replacementPath}); err != nil {
		t.Fatal(err)
	}
	var replacement pcasPolicyReplacement
	readTestJSON(t, replacementPath, &replacement)
	currentPolicy := recovery.Policy{TrustRootDER: policy.TrustRootDER, Threshold: policy.Threshold, Roster: policy.Roster}
	changedPolicy := recovery.Policy{TrustRootDER: nextPolicy.TrustRootDER, Threshold: nextPolicy.Threshold, Roster: nextPolicy.Roster}
	if err := recovery.VerifyPolicyReplacement(policy.IdentityID, currentPolicy, changedPolicy, replacement.ReplacementSignature); err != nil {
		t.Fatalf("root-signed replacement did not verify: %v", err)
	}
	if err := recovery.VerifyPolicyReplacement(policy.IdentityID, changedPolicy, currentPolicy, replacement.ReplacementSignature); err == nil {
		t.Fatal("a replacement signature verified for the reverse change")
	}
	aApproval := filepath.Join(dir, "a-approval.json")
	bApproval := filepath.Join(dir, "b-approval.json")
	for _, tc := range []struct{ key, id, out string }{{aKey, a.ID, aApproval}, {bKey, b.ID, bApproval}} {
		if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "approve", StatementFile: statementPath, PrivateKey: tc.key,
			ID: tc.id, PolicyFile: policyPath, ChainFile: chainPath, SuccessorFile: successorPath,
			PinnedRootFile: filepath.Join(dir, "root.json"), PinnedAttestationFile: attestPath, Output: tc.out}); err != nil {
			t.Fatal(err)
		}
	}
	var approvals []recovery.Approval
	for _, path := range []string{aApproval, bApproval} {
		var approval recovery.Approval
		readTestJSON(t, path, &approval)
		approvals = append(approvals, approval)
	}
	approvalsPath := filepath.Join(dir, "approvals.json")
	writeTestJSON(t, approvalsPath, approvals)
	assembledPath := filepath.Join(dir, "authorization.json")
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "assemble", PolicyFile: policyPath, StatementFile: statementPath,
		RosterSignatureFile: rosterPath, ApprovalsFile: approvalsPath, Output: assembledPath}); err != nil {
		t.Fatal(err)
	}
	var assembled recovery.RecoveryAuthorization
	readTestJSON(t, assembledPath, &assembled)
	if err := recovery.VerifyAuthorization(assembled, root.PubDER, recovery.Expected{IdentityID: "identity-1", TenantID: "tenant-1", Epoch: 1, SuccessorAlg: "ECDSA-P384", SuccessorPub: root.PubDER}); err != nil {
		t.Fatalf("assembled authorization not independently verifiable: %v", err)
	}
	assembled.Approvals = assembled.Approvals[:1]
	writeTestJSON(t, filepath.Join(dir, "one-approval.json"), assembled.Approvals)
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "assemble", PolicyFile: policyPath, StatementFile: statementPath,
		RosterSignatureFile: rosterPath, ApprovalsFile: filepath.Join(dir, "one-approval.json"), Output: filepath.Join(dir, "invalid.json")}); err == nil {
		t.Fatal("one custodian cannot satisfy a 2-of-2 recovery")
	}
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "approve", StatementFile: statementPath, PrivateKey: rootKey,
		ID: a.ID, PolicyFile: policyPath, ChainFile: chainPath, SuccessorFile: successorPath,
		PinnedRootFile: filepath.Join(dir, "root.json"), PinnedAttestationFile: attestPath, Output: filepath.Join(dir, "wrong-key.json")}); err == nil {
		t.Fatal("root key cannot impersonate a rostered custodian")
	}
	writeTestJSON(t, successorPath+".wrong", map[string]any{
		"identity_id": "identity-1", "deployment_scope": "wrong-scope", "epoch": 1,
		"algorithm": "ECDSA-P384", "public_key_der": root.PubDER, "signer_signature": []byte("signed-receipt"), "event_id": "prepared-event",
	})
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "statement", ChainFile: chainPath, SuccessorFile: successorPath + ".wrong",
		PinnedRootFile: filepath.Join(dir, "root.json"), PinnedAttestationFile: attestPath, Nonce: "x", Output: filepath.Join(dir, "wrong-statement.json")}); err == nil {
		t.Fatal("statement must reject another deployment scope")
	}
	writeTestJSON(t, successorPath+".forged", map[string]any{
		"tenant_id": prepared.TenantID, "identity_id": prepared.IdentityID,
		"deployment_scope": prepared.DeploymentScope, "epoch": prepared.Epoch,
		"algorithm": prepared.Algorithm, "public_key_der": prepared.PublicKeyDER, "handle": prepared.Handle,
		"request_id": prepared.RequestID, "signer_signature": []byte("forged-signature"),
		"event_id": succession.RecoverySuccessorEventID("tenant-1", "identity-1", 1),
	})
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "statement", ChainFile: chainPath, SuccessorFile: successorPath + ".forged",
		PinnedRootFile: filepath.Join(dir, "root.json"), PinnedAttestationFile: attestPath, Nonce: "incident-unique-1", Output: filepath.Join(dir, "forged-statement.json")}); err == nil {
		t.Fatal("statement must verify the prepared successor's signer signature")
	}

	// C0030: a key made outside the signer signs its own receipt. Without the
	// pinned signer's attestation the custodians' tool refuses it.
	outside, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	outsideReceipt := succession.RecoverySuccessorPreparedV1{TenantID: "tenant-1", IdentityID: "identity-1",
		DeploymentScope: "qa-scope", Epoch: 1, Algorithm: string(crypto.ECDSAP256), PublicKeyDER: outside.Public().DER,
		Handle: succession.TenantKeyHandle("tenant-1", "identity-1", 1), RequestID: "prepare-1"}
	outsideMessage, err := succession.RecoverySuccessorSigningMessage(outsideReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if outsideReceipt.SignerSignature, err = outside.Sign(outsideMessage, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	writeOutside := func(name string, algorithm string, publicDER, signature []byte) string {
		path := filepath.Join(dir, name)
		writeTestJSON(t, path, map[string]any{
			"tenant_id": outsideReceipt.TenantID, "identity_id": outsideReceipt.IdentityID,
			"deployment_scope": outsideReceipt.DeploymentScope, "epoch": outsideReceipt.Epoch,
			"algorithm": outsideReceipt.Algorithm, "public_key_der": outsideReceipt.PublicKeyDER, "handle": outsideReceipt.Handle,
			"request_id": outsideReceipt.RequestID, "signer_signature": outsideReceipt.SignerSignature,
			"event_id":              succession.RecoverySuccessorEventID("tenant-1", "identity-1", 1),
			"attestation_algorithm": algorithm, "attestation_public_key_der": publicDER, "attestation_signature": signature,
		})
		return path
	}
	outsideAttested, err := succession.RecoverySuccessorAttestationMessage(outsideReceipt)
	if err != nil {
		t.Fatal(err)
	}
	selfAttestation, err := outside.Sign(outsideAttested, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"no attestation":                writeOutside("outside-bare.json", "", nil, nil),
		"attested by its own key":       writeOutside("outside-self.json", string(crypto.ECDSAP256), outside.Public().DER, selfAttestation),
		"another receipt's attestation": writeOutside("outside-borrowed.json", prepared.AttestationAlgorithm, prepared.AttestationPublicKeyDER, prepared.AttestationSignature),
	} {
		if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "statement", ChainFile: chainPath, SuccessorFile: path,
			PinnedRootFile: filepath.Join(dir, "root.json"), PinnedAttestationFile: attestPath, Nonce: "incident-unique-1",
			Output: filepath.Join(dir, "outside-statement.json")}); err == nil {
			t.Fatalf("statement accepted a successor the pinned signer did not attest (%s)", name)
		}
	}
	if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "statement", ChainFile: chainPath, SuccessorFile: successorPath,
		PinnedRootFile: filepath.Join(dir, "root.json"), Nonce: "incident-unique-1",
		Output: filepath.Join(dir, "unpinned-statement.json")}); err == nil {
		t.Fatal("statement ran without a pinned signer attestation key")
	}

	// A padded chain: unverified records after the genesis used to set the
	// epoch by their count alone.
	padded := func(name string, fields succession.CommitmentFields) string {
		record, err := json.Marshal(succession.SuccessionRecord{Fields: fields, PredecessorAtt: []byte("unsigned"),
			Possession: succession.PossessionProof{Kind: succession.ProofSuccessorSignature, Signature: []byte("unsigned")}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		writeTestJSON(t, path, map[string]any{"identity_id": "identity-1", "genesis": genesis,
			"trust_root_public_der": root.PubDER, "records": [][]byte{record}, "count": 1})
		return path
	}
	base := succession.CommitmentFields{TenantID: "tenant-1", IdentityID: "identity-1", DeploymentScope: "qa-scope",
		Epoch: 1, PredecessorEpoch: 0, PredecessorAlg: genesis.Algorithm, PredecessorPub: genesis.PublicKey,
		SuccessorAlg: crypto.ECDSAP256, SuccessorPub: outside.Public().DER, HashAlg: succession.HashAlgSHA256}
	recoveryFields := base
	recoveryFields.RecordType = succession.RecordType("recovery")
	laterPrepared := prepared
	laterPrepared.Epoch, laterPrepared.Handle = 2, succession.TenantKeyHandle("tenant-1", "identity-1", 2)
	laterMessage, err := succession.RecoverySuccessorSigningMessage(laterPrepared)
	if err != nil {
		t.Fatal(err)
	}
	if laterPrepared.SignerSignature, err = crypto.SignMessage(rootSigner, laterMessage); err != nil {
		t.Fatal(err)
	}
	laterAttested, err := succession.RecoverySuccessorAttestationMessage(laterPrepared)
	if err != nil {
		t.Fatal(err)
	}
	if laterPrepared.AttestationSignature, err = attestKey.Sign(laterAttested, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	laterPath := filepath.Join(dir, "successor-epoch-2.json")
	writeTestJSON(t, laterPath, map[string]any{
		"tenant_id": laterPrepared.TenantID, "identity_id": laterPrepared.IdentityID,
		"deployment_scope": laterPrepared.DeploymentScope, "epoch": laterPrepared.Epoch,
		"algorithm": laterPrepared.Algorithm, "public_key_der": laterPrepared.PublicKeyDER, "handle": laterPrepared.Handle,
		"request_id": laterPrepared.RequestID, "signer_signature": laterPrepared.SignerSignature,
		"event_id":              succession.RecoverySuccessorEventID("tenant-1", "identity-1", 2),
		"attestation_algorithm": laterPrepared.AttestationAlgorithm, "attestation_public_key_der": laterPrepared.AttestationPublicKeyDER,
		"attestation_signature": laterPrepared.AttestationSignature,
	})
	for name, tc := range map[string]struct{ chain, roots string }{
		"unsigned rotation record":                {padded("padded-rotation.json", base), ""},
		"recovery record with no pinned root":     {padded("padded-recovery.json", recoveryFields), ""},
		"recovery record the pinned root refused": {padded("padded-recovery-2.json", recoveryFields), filepath.Join(dir, "root.json")},
	} {
		if err := runOfflinePCASRecovery(pcasOfflineOptions{Mode: "statement", ChainFile: tc.chain, SuccessorFile: laterPath,
			PinnedRootFile: filepath.Join(dir, "root.json"), PinnedAttestationFile: attestPath, PinnedRecoveryRootFiles: tc.roots,
			Nonce: "incident-unique-1", Output: filepath.Join(dir, "padded-statement.json")}); err == nil {
			t.Fatalf("statement accepted an inflated epoch from an unverified chain (%s)", name)
		}
	}
}

func writeTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- test helper reads only t.TempDir fixture paths (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, value); err != nil {
		t.Fatal(err)
	}
}

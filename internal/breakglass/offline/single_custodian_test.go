// SPDX-License-Identifier: BUSL-1.1

package offline

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

func singleCustodianFixture(t *testing.T, single bool) (OfflinePolicy, OfflineRequest, func([]byte) []byte) {
	t.Helper()
	pub, sign, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "recovery.example.test", DNSNames: []string{"recovery.example.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	policy := OfflinePolicy{
		TenantID: "tenant-a", DeploymentID: "lab-a", Epoch: 1, Threshold: 1, MaxTTLSeconds: 900,
		PermittedDNSSuffixes: []string{"example.test"}, SingleCustodian: single,
		Custodians: []OfflineCustodian{{ID: "solo", PublicKeyDER: pub}},
	}
	req := OfflineRequest{
		ID: "emergency-1", TenantID: "tenant-a", DeploymentID: "lab-a", Epoch: 1,
		CAKeySHA256: crypto.SHA256Hex([]byte("recovery CA public key")), Requester: "solo",
		Subject: "recovery.example.test", CSRDER: csr, Reason: "restore service", TTLSeconds: 600,
		ExpiresAt: time.Now().Add(time.Hour).UTC(),
	}
	return policy, req, sign
}

// TestSingleCustodianPolicyIsExplicit: threshold 1 is refused unless the
// signed-over policy says single_custodian, and then it needs exactly one
// custodian.
func TestSingleCustodianPolicyIsExplicit(t *testing.T) {
	policy, _, _ := singleCustodianFixture(t, false)
	if err := ValidateOfflinePolicy(policy); err == nil {
		t.Fatal("threshold 1 without single_custodian was accepted")
	}
	policy.SingleCustodian = true
	if err := ValidateOfflinePolicy(policy); err != nil {
		t.Fatalf("explicit single-custodian policy refused: %v", err)
	}
	other, _, _ := singleCustodianFixture(t, true)
	policy.Custodians = append(policy.Custodians, other.Custodians[0])
	if err := ValidateOfflinePolicy(policy); err == nil || !strings.Contains(err.Error(), "exactly one custodian") {
		t.Fatalf("single_custodian with two custodians = %v; want refused", err)
	}
	policy.Custodians = policy.Custodians[:1]
	policy.Threshold = 2
	if err := ValidateOfflinePolicy(policy); err == nil {
		t.Fatal("single_custodian with threshold 2 was accepted")
	}
}

// TestSingleCustodianMayApproveOwnRequest: the one custodian may be the
// requester under the explicit policy, still needs a valid signature, and the
// default policy still refuses a self-approving custodian.
func TestSingleCustodianMayApproveOwnRequest(t *testing.T) {
	policy, req, sign := singleCustodianFixture(t, true)
	message, err := req.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	good := []OfflineApproval{{CustodianID: "solo", Signature: sign(message)}}
	if err := VerifyOfflineApprovals(policy, req, good, time.Now()); err != nil {
		t.Fatalf("single custodian approving own request: %v", err)
	}
	if err := VerifyOfflineApprovals(policy, req, []OfflineApproval{{CustodianID: "solo", Signature: []byte("forged")}}, time.Now()); err == nil {
		t.Fatal("accepted a forged single-custodian signature")
	}
	if err := VerifyOfflineApprovals(policy, req, nil, time.Now()); err == nil {
		t.Fatal("accepted no approval")
	}
	// A signature over a different request does not carry over.
	altered := req
	altered.Reason = "other"
	if err := VerifyOfflineApprovals(policy, altered, good, time.Now()); err == nil {
		t.Fatal("accepted a signature over a different request")
	}
	// Without the flag the self-approving custodian is refused (two-custodian
	// shape, same requester as a custodian).
	pubB, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	def := policy
	def.SingleCustodian = false
	def.Threshold = 2
	def.Custodians = append(append([]OfflineCustodian(nil), policy.Custodians...), OfflineCustodian{ID: "bob", PublicKeyDER: pubB})
	if err := VerifyOfflineApprovals(def, req, good, time.Now()); err == nil {
		t.Fatal("default policy accepted a self-approving custodian")
	}
}

// TestSingleCustodianFieldIsAdditiveAndSignedOver: policies without the field
// serialize byte-identically to before; the flag changes the signed bytes.
func TestSingleCustodianFieldIsAdditiveAndSignedOver(t *testing.T) {
	policy, _, _ := singleCustodianFixture(t, false)
	off, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(off), "single_custodian") {
		t.Fatalf("default policy serializes the new field: %s", off)
	}
	policy.SingleCustodian = true
	on, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(on), `"single_custodian":true`) || crypto.SHA256Hex(on) == crypto.SHA256Hex(off) {
		t.Fatalf("flag is not part of the policy bytes: %s", on)
	}
}

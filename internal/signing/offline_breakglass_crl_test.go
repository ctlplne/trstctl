// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/breakglass/offline"
	"trstctl.com/trstctl/internal/crypto"
)

// The recovery CA's list is signed only with the quorum that approved exactly its serials.
func TestOfflineVaultSignsAListOnlyWithAQuorum(t *testing.T) {
	vault, err := NewOfflineBreakglassVault(t.TempDir(), inPackageTestKEK(t))
	if err != nil {
		t.Fatal(err)
	}
	pubA, signA, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubB, signB, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	policy := offline.OfflinePolicy{TenantID: "tenant-a", DeploymentID: "lab-a", Epoch: 1, Threshold: 2, MaxTTLSeconds: 900,
		Requesters: []string{"on-call"}, PermittedDNSSuffixes: []string{"example.test"},
		Custodians: []offline.OfflineCustodian{{ID: "alice", PublicKeyDER: pubA}, {ID: "bob", PublicKeyDER: pubB}}}
	kit, err := vault.Provision(policy, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serials, err := offline.NormalizeSerials([]string{"E8:F9:FC:04", "0a1b", "e8f9fc04"})
	if err != nil || !slices.Equal(serials, []string{"a1b", "e8f9fc04"}) {
		t.Fatalf("serials = %v, %v", serials, err)
	}
	request := offline.CRLRequest{ID: "list-1", TenantID: "tenant-a", DeploymentID: "lab-a", Epoch: 1,
		CAKeySHA256: crypto.SHA256Hex(kit.PublicKeyDER), Requester: "on-call", Reason: "the laptop with the key is gone",
		Serials: serials, ValiditySeconds: 3600, PreparedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC()}
	message, err := request.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	approvals := []offline.OfflineApproval{{CustodianID: "alice", Signature: signA(message)}, {CustodianID: "bob", Signature: signB(message)}}
	if _, _, _, err := vault.SignCRL(request, approvals[:1]); err == nil {
		t.Fatal("one custodian signed a list")
	}
	more := request
	more.Serials = []string{"a1b", "e8f9fc04", "ff"}
	if _, _, _, err := vault.SignCRL(more, approvals); err == nil {
		t.Fatal("approvals of one list signed another")
	}
	der, nextUpdate, _, err := vault.SignCRL(request, approvals)
	if err != nil {
		t.Fatal(err)
	}
	info, err := crypto.ParseCRL(der, kit.CACertDER)
	if err != nil || !slices.Equal(info.RevokedSerials, serials) && len(info.RevokedSerials) != 2 ||
		!info.NextUpdate.Equal(nextUpdate.Truncate(time.Second)) || len(info.IssuingDistributionPointURLs) != 0 {
		t.Fatalf("list = %+v, %v", info, err)
	}
}

// An approved list is signed once, a request that is older than the newest list is
// refused, and a list that lacks serials of the last one says which.
func TestOfflineVaultSignsAnApprovedListOnce(t *testing.T) {
	vault, err := NewOfflineBreakglassVault(t.TempDir(), inPackageTestKEK(t))
	if err != nil {
		t.Fatal(err)
	}
	pubA, signA, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubB, signB, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	policy := offline.OfflinePolicy{TenantID: "tenant-a", DeploymentID: "lab-a", Epoch: 1, Threshold: 2, MaxTTLSeconds: 900,
		Requesters: []string{"on-call"}, PermittedDNSSuffixes: []string{"example.test"},
		Custodians: []offline.OfflineCustodian{{ID: "alice", PublicKeyDER: pubA}, {ID: "bob", PublicKeyDER: pubB}}}
	kit, err := vault.Provision(policy, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	approved := func(id string, serials ...string) (offline.CRLRequest, []offline.OfflineApproval) {
		t.Helper()
		request := offline.CRLRequest{ID: id, TenantID: "tenant-a", DeploymentID: "lab-a", Epoch: 1,
			CAKeySHA256: crypto.SHA256Hex(kit.PublicKeyDER), Requester: "on-call", Reason: "gone", Serials: serials,
			ValiditySeconds: 3600, PreparedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC()}
		message, err := request.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		return request, []offline.OfflineApproval{{CustodianID: "alice", Signature: signA(message)}, {CustodianID: "bob", Signature: signB(message)}}
	}
	first, firstApprovals := approved("list-1", "a1b")
	early, earlyApprovals := approved("list-early", "a1b")
	der, _, _, err := vault.SignCRL(first, firstApprovals)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	second, secondApprovals := approved("list-2", "a1b", "e8f9fc04")
	if _, _, dropped, err := vault.SignCRL(second, secondApprovals); err != nil || len(dropped) != 0 {
		t.Fatalf("second list: dropped %v, %v", dropped, err)
	}
	again, _, _, err := vault.SignCRL(first, firstApprovals)
	if err != nil || !slices.Equal(again, der) {
		t.Fatalf("the first request is signed a second time (err %v)", err)
	}
	if _, _, _, err := vault.SignCRL(early, earlyApprovals); err == nil {
		t.Fatal("a request approved before the newest list was signed after it")
	}
	time.Sleep(10 * time.Millisecond)
	shorter, shorterApprovals := approved("list-3", "a1b")
	if _, _, dropped, err := vault.SignCRL(shorter, shorterApprovals); err != nil || !slices.Equal(dropped, []string{"e8f9fc04"}) {
		t.Fatalf("shorter list: dropped %v, %v", dropped, err)
	}
}

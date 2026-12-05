// SPDX-License-Identifier: BUSL-1.1

package signerwiring

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/recovery"
)

// stubCustody stands in for the signer's key custody. The pin check runs
// before any custody call, so a refused mint never reaches it.
type stubCustody struct{ signing.SignerCustody }

func recoveryMintRequest(t *testing.T, root []byte) signing.RecoveryMintRequest {
	t.Helper()
	const tenant, identity, scope = "11111111-1111-4111-8111-111111111111", "spiffe://c0514.example/web", "spiffe://c0514.example"
	fields, err := json.Marshal(succession.CommitmentFields{
		TenantID: tenant, IdentityID: identity, Epoch: 1, PredecessorEpoch: 0, DeploymentScope: scope,
		CommitmentVersion: 2, RecordType: succession.RecordType("recovery"), PolicyRef: "pcas:recovery:c0514",
		HashAlg: succession.HashAlgSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := json.Marshal(recovery.RecoveryAuthorization{Statement: recovery.RecoveryStatement{DeploymentScope: scope}})
	if err != nil {
		t.Fatal(err)
	}
	return signing.RecoveryMintRequest{CommitmentFieldsJSON: fields, AuthorizationJSON: auth, TrustRootPublicDER: root}
}

// TestC0514RecoveryMintRefusesARootTheSignerDidNotPin is the finding's
// attacker: the control-plane peer names its own trust root. The signer
// refuses unless its own operator pinned that root in the custody directory.
func TestC0514RecoveryMintRefusesARootTheSignerDidNotPin(t *testing.T) {
	dir := t.TempDir()
	m, err := NewProductionMinter(Config{SignerID: "s", RecoveryRoots: func() ([][]byte, error) { return LoadRecoveryRoots(dir) }})
	if err != nil {
		t.Fatal(err)
	}
	m.custody = stubCustody{}
	attackerRoot := []byte("attacker-chosen-root")

	// No file: nothing is pinned, every recovery mint is refused.
	if _, err := m.MintRecovery(context.Background(), recoveryMintRequest(t, attackerRoot)); !errors.Is(err, ErrRecoveryRootNotPinned) {
		t.Fatalf("mint with no pinned roots = %v, want ErrRecoveryRootNotPinned", err)
	}
	// A different root is pinned: the request's root is still refused.
	pin := func(entries ...recovery.Approver) {
		t.Helper()
		var raw []byte
		for _, entry := range entries {
			one, err := json.MarshalIndent(entry, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			raw = append(append(raw, one...), '\n')
		}
		if err := os.WriteFile(filepath.Join(dir, RecoveryRootsFile), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pin(recovery.Approver{ID: "operator-root", PubDER: []byte("operator-root-der")})
	if _, err := m.MintRecovery(context.Background(), recoveryMintRequest(t, attackerRoot)); !errors.Is(err, ErrRecoveryRootNotPinned) {
		t.Fatalf("mint under an unpinned root = %v, want ErrRecoveryRootNotPinned", err)
	}
	if _, err := m.MintRecovery(context.Background(), recoveryMintRequest(t, nil)); !errors.Is(err, ErrRecoveryRootNotPinned) {
		t.Fatalf("mint with an empty root = %v, want ErrRecoveryRootNotPinned", err)
	}
	// A minter built with no loader refuses too.
	bare, err := NewProductionMinter(Config{SignerID: "s"})
	if err != nil {
		t.Fatal(err)
	}
	bare.custody = stubCustody{}
	if _, err := bare.MintRecovery(context.Background(), recoveryMintRequest(t, []byte("operator-root-der"))); !errors.Is(err, ErrRecoveryRootNotPinned) {
		t.Fatalf("mint with no loader = %v, want ErrRecoveryRootNotPinned", err)
	}
	// Pinned without a restart: the same minter now gets past the pin check
	// (and stops at the stub custody, which holds no key).
	pin(recovery.Approver{ID: "operator-root", PubDER: []byte("operator-root-der")}, recovery.Approver{ID: "second", PubDER: attackerRoot})
	func() {
		defer func() { _ = recover() }() // the stub custody has no methods to call
		if _, err := m.MintRecovery(context.Background(), recoveryMintRequest(t, attackerRoot)); errors.Is(err, ErrRecoveryRootNotPinned) {
			t.Fatal("a root the operator pinned was refused")
		}
	}()
}

func TestC0514LoadRecoveryRootsFormats(t *testing.T) {
	dir := t.TempDir()
	if roots, err := LoadRecoveryRoots(dir); err != nil || roots != nil {
		t.Fatalf("absent file = %v, %v; want no roots and no error", roots, err)
	}
	if roots, err := LoadRecoveryRoots(""); err != nil || roots != nil {
		t.Fatalf("unset dir = %v, %v; want no roots and no error", roots, err)
	}
	path := filepath.Join(dir, RecoveryRootsFile)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"ID":"a","PubDER":"YQ=="}` + "\n" + `[{"ID":"b","PubDER":"Yg=="},{"ID":"c","PubDER":"Yw=="}]`)
	roots, err := LoadRecoveryRoots(dir)
	if err != nil || len(roots) != 3 || string(roots[0]) != "a" || string(roots[2]) != "c" {
		t.Fatalf("mixed file = %q, %v", roots, err)
	}
	for name, body := range map[string]string{
		"empty": "", "not json": "-----BEGIN PUBLIC KEY-----", "no key": `{"ID":"a"}`, "empty array": `[]`,
	} {
		write(body)
		if _, err := LoadRecoveryRoots(dir); err == nil {
			t.Fatalf("%s: a file that pins nothing usable must fail loudly", name)
		}
	}
}

// TestC0514RecoveryPreparationStaysAboveTheSignerFloor: the control-plane peer
// cannot have the signer create a second key for an epoch it already settled.
func TestC0514RecoveryPreparationStaysAboveTheSignerFloor(t *testing.T) {
	const tenant, identity = "11111111-1111-4111-8111-111111111111", "spiffe://c0514.example/web"
	m, err := NewProductionMinter(Config{SignerID: "s"})
	if err != nil {
		t.Fatal(err)
	}
	m.custody = stubCustody{}
	// A recovery at epoch 3 settles the floor there.
	if _, err := m.GuardRecoverySuccession(tenant, identity, 2, func() ([]byte, error) { return []byte("record"), nil }); err != nil {
		t.Fatal(err)
	}
	if got := m.EpochFloor(tenant, identity); got != 3 {
		t.Fatalf("floor = %d, want 3", got)
	}
	for _, epoch := range []uint64{1, 3} {
		_, err := m.PrepareRecoverySuccessor(context.Background(), signing.RecoveryPrepareRequest{
			TenantID: tenant, IdentityID: identity, Epoch: epoch, DeploymentScope: "spiffe://c0514.example",
			RequestID: "req-1", Algorithm: "ECDSA-P256",
		})
		if err == nil || err.Error() != "recovery preparation epoch is not above the signer's epoch floor" {
			t.Fatalf("preparation at settled epoch %d = %v, want the floor refusal", epoch, err)
		}
	}
}

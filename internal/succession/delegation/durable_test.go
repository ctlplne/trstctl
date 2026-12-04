// SPDX-License-Identifier: BUSL-1.1

package delegation_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/succession/delegation"
)

func TestDurableDelegationTenantAndFirstWriterFences(t *testing.T) {
	dir := t.TempDir()
	store := delegation.NewDurableScopeStore(dir)
	key, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(_ string, body []byte) ([]byte, []byte, error) {
		sig, err := key.Sign(body, crypto.SignOptions{Hash: crypto.SHA256})
		return key.Public().DER, sig, err
	}
	const tenantA = "11111111-1111-1111-1111-111111111111"
	const tenantB = "22222222-2222-2222-2222-222222222222"
	root := delegation.Command{TenantID: tenantA, OperationID: "root-1", Kind: "scope", ScopeID: "root", EpochFloor: 2}
	first, err := store.Apply(root, sign)
	if err != nil {
		t.Fatal(err)
	}
	second, err := delegation.NewDurableScopeStore(dir).Apply(root, sign)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(second)
	if !bytes.Equal(a, b) {
		t.Fatal("exact retry changed signed receipt")
	}
	bad := root
	bad.EpochFloor = 1
	if _, err := store.Apply(bad, sign); err == nil || !strings.Contains(err.Error(), "operation id reused") {
		t.Fatalf("conflicting operation = %v", err)
	}
	bad.OperationID = "root-lower"
	if _, err := store.Apply(bad, sign); err == nil || !strings.Contains(err.Error(), "cannot decrease") {
		t.Fatalf("floor regression = %v", err)
	}
	bad = root
	bad.OperationID, bad.ParentScopeID = "root-reparent", "other"
	if _, err := store.Apply(bad, sign); err == nil || !strings.Contains(err.Error(), "parent is immutable") {
		t.Fatalf("reparent = %v", err)
	}
	if _, err := store.Apply(delegation.Command{TenantID: tenantB, OperationID: "other-tenant", Kind: "scope", ScopeID: "root", EpochFloor: 0}, sign); err != nil {
		t.Fatalf("another tenant may own same scope id: %v", err)
	}
	child := delegation.Command{TenantID: tenantA, OperationID: "child", Kind: "scope", ScopeID: "app", ParentScopeID: "root"}
	if _, err := store.Apply(child, sign); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckAndBind(tenantA, "app", 1); err == nil {
		t.Fatal("ancestor floor did not refuse tenant A")
	}
	if _, err := store.CheckAndBind(tenantB, "root", 1); err != nil {
		t.Fatalf("tenant B inherited tenant A floor: %v", err)
	}
	if _, err := store.CheckAndBind(tenantB, "app", 1); err == nil {
		t.Fatal("tenant B borrowed tenant A child scope")
	}
	floor := delegation.Command{TenantID: tenantA, OperationID: "floor-3", Kind: "floor", ScopeID: "app", EpochFloor: 3}
	receipt, err := store.Apply(floor, sign)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.AppliedParentScopeID != "root" || receipt.AppliedFloor != 3 {
		t.Fatalf("floor receipt omitted signer-held parent/state: %+v", receipt)
	}
	restarted := delegation.NewDurableScopeStore(dir)
	if _, err := restarted.CheckAndBind(tenantA, "app", 2); err == nil {
		t.Fatal("restart lost floor")
	}
	if _, err := restarted.CheckAndBind(tenantA, "app", 3); err != nil {
		t.Fatalf("compliant epoch after restart: %v", err)
	}
}

func TestDelegationRejectsUnprojectableFloorBeforeSigning(t *testing.T) {
	store := delegation.NewDurableScopeStore(t.TempDir())
	called := false
	_, err := store.Apply(delegation.Command{
		TenantID: "11111111-1111-1111-1111-111111111111", OperationID: "overflow",
		Kind: "scope", ScopeID: "root", EpochFloor: uint64(math.MaxInt64) + 1,
	}, func(string, []byte) ([]byte, []byte, error) {
		called = true
		return nil, nil, nil
	})
	if err == nil || called {
		t.Fatalf("unprojectable floor reached signing: err=%v signed=%v", err, called)
	}
	key, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := store.Apply(delegation.Command{
		TenantID: "11111111-1111-1111-1111-111111111111", OperationID: "maximum",
		Kind: "scope", ScopeID: "root", EpochFloor: uint64(math.MaxInt64),
	}, func(_ string, body []byte) ([]byte, []byte, error) {
		sig, err := key.Sign(body, crypto.SignOptions{Hash: crypto.SHA256})
		return key.Public().DER, sig, err
	})
	if err != nil || receipt.AppliedFloor != uint64(math.MaxInt64) {
		t.Fatalf("projectable boundary floor refused: receipt=%+v err=%v", receipt, err)
	}
}

func durableTestSigner(t *testing.T) func(string, []byte) ([]byte, []byte, error) {
	t.Helper()
	key, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	return func(_ string, body []byte) ([]byte, []byte, error) {
		sig, err := key.Sign(body, crypto.SignOptions{Hash: crypto.SHA256})
		return key.Public().DER, sig, err
	}
}

func TestN0068ScopeIDBoundAndCharset(t *testing.T) {
	store := delegation.NewDurableScopeStore(t.TempDir())
	sign := durableTestSigner(t)
	const tenant = "11111111-1111-1111-1111-111111111111"
	ok := []string{"root", "qa-root", "a.b_c:d/e-F9", strings.Repeat("x", delegation.MaxScopeIDLen)}
	for i, id := range ok {
		if _, err := store.Apply(delegation.Command{TenantID: tenant, OperationID: "ok-" + string(rune('a'+i)), Kind: "scope", ScopeID: id}, sign); err != nil {
			t.Fatalf("valid id %q refused: %v", id, err)
		}
	}
	for i, id := range []string{strings.Repeat("x", delegation.MaxScopeIDLen+1), "has space", "semi;colon", "nul\x00", "unié", "new\nline"} {
		_, err := store.Apply(delegation.Command{TenantID: tenant, OperationID: "bad-" + string(rune('a'+i)), Kind: "scope", ScopeID: id}, sign)
		if err == nil {
			t.Fatalf("scope id %q accepted", id)
		}
	}
	_, err := store.Apply(delegation.Command{TenantID: tenant, OperationID: "bad-parent", Kind: "scope", ScopeID: "child",
		ParentScopeID: strings.Repeat("p", delegation.MaxScopeIDLen+1)}, sign)
	if err == nil {
		t.Fatal("over-long parent id accepted")
	}
}

func TestN0068PerTenantScopeCap(t *testing.T) {
	store := delegation.NewDurableScopeStore(t.TempDir())
	sign := durableTestSigner(t)
	const tenantA = "11111111-1111-1111-1111-111111111111"
	const tenantB = "22222222-2222-2222-2222-222222222222"
	for i := 0; i < delegation.MaxScopesPerTenant; i++ {
		id := fmt.Sprintf("s%d", i)
		if _, err := store.Apply(delegation.Command{TenantID: tenantA, OperationID: "op-" + id, Kind: "scope", ScopeID: id}, sign); err != nil {
			t.Fatalf("scope %d: %v", i, err)
		}
	}
	if _, err := store.Apply(delegation.Command{TenantID: tenantA, OperationID: "op-over", Kind: "scope", ScopeID: "over"}, sign); err == nil {
		t.Fatal("scope beyond the per-tenant cap accepted")
	}
	// Raising an existing scope's floor is not a new scope and still works.
	if _, err := store.Apply(delegation.Command{TenantID: tenantA, OperationID: "op-raise", Kind: "floor", ScopeID: "s0", EpochFloor: 1}, sign); err != nil {
		t.Fatalf("floor raise at cap refused: %v", err)
	}
	// Another tenant is unaffected.
	if _, err := store.Apply(delegation.Command{TenantID: tenantB, OperationID: "op-b", Kind: "scope", ScopeID: "over"}, sign); err != nil {
		t.Fatalf("other tenant blocked by cap: %v", err)
	}
}

func TestN0068NoOpFloorRefusedAndNotJournaled(t *testing.T) {
	dir := t.TempDir()
	store := delegation.NewDurableScopeStore(dir)
	sign := durableTestSigner(t)
	const tenant = "11111111-1111-1111-1111-111111111111"
	if _, err := store.Apply(delegation.Command{TenantID: tenant, OperationID: "root", Kind: "scope", ScopeID: "root", EpochFloor: 2}, sign); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pcas-delegation-scopes-v2.json")
	before, err := os.ReadFile(path) // #nosec G304 -- the test's own temp directory (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(delegation.Command{TenantID: tenant, OperationID: "noop", Kind: "floor", ScopeID: "root", EpochFloor: 2}, sign); err == nil {
		t.Fatal("no-op floor command accepted")
	}
	after, err := os.ReadFile(path) // #nosec G304 -- the test's own temp directory (CWE-22)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("refused no-op floor changed the journal: err=%v", err)
	}
}

func TestN0068MintPathUsesMemoryIndexAndRestartRebuilds(t *testing.T) {
	dir := t.TempDir()
	store := delegation.NewDurableScopeStore(dir)
	sign := durableTestSigner(t)
	const tenant = "11111111-1111-1111-1111-111111111111"
	if _, err := store.Apply(delegation.Command{TenantID: tenant, OperationID: "root", Kind: "scope", ScopeID: "root", EpochFloor: 1}, sign); err != nil {
		t.Fatal(err)
	}
	// Corrupt the file on disk. A store that already loaded must keep answering
	// from memory (no per-mint file read); a restarted store must fail closed.
	path := filepath.Join(dir, "pcas-delegation-scopes-v2.json")
	good, err := os.ReadFile(path) // #nosec G304 -- the test's own temp directory (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckAndBind(tenant, "root", 1); err != nil {
		t.Fatalf("mint path re-read the file: %v", err)
	}
	if _, err := store.CheckAndBind(tenant, "root", 0); err == nil {
		t.Fatal("floor not enforced from memory")
	}
	if _, err := delegation.NewDurableScopeStore(dir).CheckAndBind(tenant, "root", 1); err == nil {
		t.Fatal("restart accepted a corrupt state file")
	}
	if err := os.WriteFile(path, good, 0o600); err != nil { // #nosec G703 -- the test's own temp directory (CWE-22)
		t.Fatal(err)
	}
	// A write is visible to the mint path immediately and after restart.
	if _, err := store.Apply(delegation.Command{TenantID: tenant, OperationID: "raise", Kind: "floor", ScopeID: "root", EpochFloor: 5}, sign); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]*delegation.DurableScopeStore{"live": store, "restart": delegation.NewDurableScopeStore(dir)} {
		if _, err := s.CheckAndBind(tenant, "root", 4); err == nil {
			t.Fatalf("%s: floor 5 not enforced", name)
		}
		if _, err := s.CheckAndBind(tenant, "root", 5); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestN0068LegacyOversizedScopeStillLoads(t *testing.T) {
	dir := t.TempDir()
	sign := durableTestSigner(t)
	const tenant = "11111111-1111-1111-1111-111111111111"
	long := strings.Repeat("L", 4*delegation.MaxScopeIDLen)
	// Write a legacy-shaped file directly (the store itself now refuses this id).
	cmd := delegation.Command{TenantID: tenant, OperationID: "legacy", Kind: "scope", ScopeID: long}
	receipt := delegation.Receipt{Command: cmd}
	body, err := receipt.SignedBody()
	if err != nil {
		t.Fatal(err)
	}
	receipt.PublicKeyDER, receipt.Signature, _ = sign("legacy", body)
	state := map[string]any{
		"scopes":     []map[string]any{{"tenant_id": tenant, "ID": long, "Parent": "", "Constraint": map[string]any{"EpochFloor": 0}}},
		"operations": map[string]any{tenant + "\x00legacy": map[string]any{"digest": "x", "receipt": receipt}},
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pcas-delegation-scopes-v2.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	store := delegation.NewDurableScopeStore(dir)
	if _, err := store.CheckAndBind(tenant, long, 0); err != nil {
		t.Fatalf("legacy oversized scope bricked the store: %v", err)
	}
	if _, err := store.Apply(delegation.Command{TenantID: tenant, OperationID: "new-long", Kind: "scope", ScopeID: long + "2"}, sign); err == nil {
		t.Fatal("new oversized scope accepted next to a legacy one")
	}
}

// N0068: one tenant's floor raises do not grow the signer-wide file without
// bound, and trimming its journal leaves another tenant's receipts alone.
func TestN0068JournalIsBoundedPerTenant(t *testing.T) {
	dir := t.TempDir()
	store := delegation.NewDurableScopeStore(dir)
	sign := durableTestSigner(t)
	const busy = "11111111-1111-1111-1111-111111111111"
	const quiet = "22222222-2222-2222-2222-222222222222"
	quietRoot := delegation.Command{TenantID: quiet, OperationID: "quiet-root", Kind: "scope", ScopeID: "root", EpochFloor: 1}
	quietFirst, err := store.Apply(quietRoot, sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(delegation.Command{TenantID: busy, OperationID: "root", Kind: "scope", ScopeID: "root", EpochFloor: 1}, sign); err != nil {
		t.Fatal(err)
	}
	total := delegation.MaxJournalPerTenant + 40
	for i := 0; i < total; i++ {
		cmd := delegation.Command{TenantID: busy, OperationID: fmt.Sprintf("raise-%d", i), Kind: "floor", ScopeID: "root", EpochFloor: uint64(i + 2)}
		if _, err := store.Apply(cmd, sign); err != nil {
			t.Fatalf("raise %d: %v", i, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pcas-delegation-scopes-v2.json")) // #nosec G304 -- the test's own temp directory (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Operations map[string]json.RawMessage `json:"operations"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if got, want := len(state.Operations), delegation.MaxJournalPerTenant+1; got != want {
		t.Fatalf("journal holds %d operations, want %d (the busy tenant's cap plus the quiet tenant's one)", got, want)
	}
	// A restart loads the trimmed file, still answers the quiet tenant's retry
	// with its original receipt, and keeps the busy tenant's floor.
	reopened := delegation.NewDurableScopeStore(dir)
	again, err := reopened.Apply(quietRoot, sign)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(quietFirst)
	b, _ := json.Marshal(again)
	if !bytes.Equal(a, b) {
		t.Fatal("the quiet tenant's retry lost its original receipt")
	}
	// A retry of a command whose receipt was trimmed is judged against the
	// current state and cannot lower the floor.
	if _, err := reopened.Apply(delegation.Command{TenantID: busy, OperationID: "raise-0", Kind: "floor", ScopeID: "root", EpochFloor: 2}, sign); err == nil {
		t.Fatal("a trimmed floor command lowered the floor on retry")
	}
	if _, err := reopened.CheckAndBind(busy, "root", uint64(total)); err == nil {
		t.Fatal("a mint below the floor passed after the journal was trimmed")
	}
}

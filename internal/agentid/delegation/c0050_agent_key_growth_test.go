// SPDX-License-Identifier: BUSL-1.1

package delegation_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/signing"
)

// C0050: every approved issuance used to leave one sealed, locked agent key in
// the shared signer for good, under a handle the caller could vary. An agent
// key is certified once and never signs again, so it now lives only for that
// one certification.
func TestC0050IssuanceLeavesNoAgentKeyInTheSigner(t *testing.T) {
	const tenant = "11111111-2222-3333-4444-555555555555"
	dir := t.TempDir()
	keyFiles := func() []string {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(dir, "keys", "*.key"))
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	srv := cr184PersistentSigner(t, dir)
	op := delegation.NewIssuanceKeyOp(delegation.IssuanceKeyOpConfig{SignerID: "c0050"})
	op.UseSignerCustody(srv)
	if err := cr184IssueAgent(t, op, tenant, 1); err != nil {
		t.Fatalf("first issuance: %v", err)
	}
	afterFirst := keyFiles()
	for nonce := byte(2); nonce < 40; nonce++ {
		// The same binding twice in a row used to fail on the kept handle.
		for range 2 {
			if err := cr184IssueAgent(t, op, tenant, nonce); err != nil {
				t.Fatalf("issuance %d: %v", nonce, err)
			}
		}
	}
	after := keyFiles()
	if len(after) != len(afterFirst) {
		t.Fatalf("signer key store grew from %d to %d files over 76 issuances", len(afterFirst), len(after))
	}
	for _, file := range after {
		if strings.HasPrefix(filepath.Base(file), "agid-agent_") {
			t.Fatalf("an agent key was kept in the signer: %s", file)
		}
	}

	// A key store written by an earlier release holds kept agent keys. They are
	// removed at the next start instead of being loaded and locked.
	srv.Shutdown()
	retired := filepath.Join(dir, "keys", "agid-agent_0123456789abcdef0123456789abcdef.key")
	if err := os.WriteFile(retired, []byte("sealed agent key from an earlier release"), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted := cr184PersistentSigner(t, dir)
	defer restarted.Shutdown()
	if _, err := os.Stat(retired); !os.IsNotExist(err) {
		t.Fatalf("a retired agent key survived signer start: %v", err)
	}
	restartedOp := delegation.NewIssuanceKeyOp(delegation.IssuanceKeyOpConfig{SignerID: "c0050"})
	restartedOp.UseSignerCustody(restarted)
	if err := cr184IssueAgent(t, restartedOp, tenant, 41); err != nil {
		t.Fatalf("issuance after restart: %v", err)
	}
	var _ signing.EphemeralKeyGenerator = restarted
}

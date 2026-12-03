// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// TestC0213SCIMTokenReloadIsPerEntryAndRevokes pins that removing or emptying
// one token file revokes that token, and that a bad file does not stop another
// tenant's rotation.
func TestC0213SCIMTokenReloadIsPerEntryAndRevokes(t *testing.T) {
	saved := scimTokenRecheck
	scimTokenRecheck = 0
	t.Cleanup(func() { scimTokenRecheck = saved })
	dir := t.TempDir()
	const oldA, newB = "c0213-token-a-original-value", "c0213-token-b-rotated-value"
	const origB = "c0213-token-b-original-value"
	fileA, fileB := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for path, value := range map[string]string{fileA: oldA, fileB: origB} {
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set, err := newSCIMTokenSet([]config.SCIMToken{
		{Name: "a", TenantID: "11111111-1111-1111-1111-111111111111", TokenFile: fileA},
		{Name: "b", TenantID: "22222222-2222-2222-2222-222222222222", TokenFile: fileB},
	})
	if err != nil {
		t.Fatal(err)
	}
	has := func(token string) bool { _, ok := set.lookup(crypto.SHA256Hex([]byte(token))); return ok }
	if !has(oldA) || !has(origB) {
		t.Fatal("both tokens must work before any change")
	}
	// A is removed; B is rotated in the same window.
	if err := os.Remove(fileA); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte(newB), 0o600); err != nil {
		t.Fatal(err)
	}
	if has(oldA) {
		t.Fatal("the removed token file did not revoke its token")
	}
	if !has(newB) || has(origB) {
		t.Fatal("one missing file blocked another entry's rotation")
	}
}

// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// A saved framework evidence pack verifies offline against the pinned key, and
// a pack that ships its own key, or whose manifest changed, does not (blind
// trial 5 had no way to check one).
func TestComplianceEvidencePackVerifyChecksTheSignedManifestOffline(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"tenant_id":"11111111-1111-1111-1111-111111111111","framework":"soc2","generated_at":"2026-12-22T10:00:00Z",` +
		`"evidence_window":{"from":"2026-09-23T10:00:00Z","through":"2026-12-22T10:00:00Z"},` +
		`"controls":[{"id":"CC6.1","status":"evidenced"},{"id":"CC6.6","status":"gap"},{"id":"CC7.2","status":"evidenced"}]}`)
	sign := func(signer *crypto.LockedSigner, m []byte) []byte {
		sig, err := crypto.SignMessage(signer, m)
		if err != nil {
			t.Fatal(err)
		}
		pack, err := json.Marshal(map[string]any{
			"framework": "soc2", "public_key_der": signer.Public().DER,
			"signed_export": map[string]any{"manifest": json.RawMessage(m), "signature": sig},
		})
		if err != nil {
			t.Fatal(err)
		}
		return pack
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pinned := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key.Public().DER}))
	good := write("pack.json", sign(key, manifest))
	var stdout, stderr bytes.Buffer
	if code := runComplianceEvidencePackVerify([]string{"--pack", good, "--public-key", pinned, "--manifest", filepath.Join(dir, "manifest.json")}, &stdout, &stderr); code != 0 {
		t.Fatalf("verify = %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "soc2 evidence pack for tenant 11111111-1111-1111-1111-111111111111") ||
		!strings.Contains(stdout.String(), "3 controls: 2 evidenced, 1 gaps, 0 unknown") {
		t.Fatalf("summary = %s", stdout.String())
	}
	if written, err := os.ReadFile(filepath.Join(dir, "manifest.json")); err != nil || !bytes.Equal(written, manifest) { // #nosec G304 -- the test's own temporary file (CWE-22)
		t.Fatalf("written manifest differs: %v", err)
	}
	// A forger who signs with their own key and ships it in the pack fails.
	forged := write("forged.json", sign(other, manifest))
	if code := runComplianceEvidencePackVerify([]string{"--pack", forged, "--public-key", pinned}, &stdout, &stderr); code == 0 {
		t.Fatal("a pack signed by another key verified")
	}
	// A changed manifest fails.
	var pack map[string]json.RawMessage
	_ = json.Unmarshal(sign(key, manifest), &pack)
	tampered := bytes.Replace(pack["signed_export"], []byte(`"gap"`), []byte(`"evidenced"`), 1)
	pack["signed_export"] = tampered
	raw, _ := json.Marshal(pack)
	if code := runComplianceEvidencePackVerify([]string{"--pack", write("tampered.json", raw), "--public-key", pinned}, &stdout, &stderr); code == 0 {
		t.Fatal("a tampered pack verified")
	}
}

// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// Saved forest migration evidence verifies with the pinned public keys alone,
// and a changed table or an unknown key does not.
func TestADCSForestsEvidenceVerifiesOffline(t *testing.T) {
	signer, err := jose.GenerateRSASigningKey("evidence")
	if err != nil {
		t.Fatal(err)
	}
	other, err := jose.GenerateRSASigningKey("evidence")
	if err != nil {
		t.Fatal(err)
	}
	pack := func(rows string) []byte {
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		if _, err := w.Write([]byte(rows)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	table := pack("forest,serial\nalpha,1a\n")
	manifest, err := json.Marshal(map[string]any{"made_at": "2027-01-01T00:00:00Z", "made_by": "auditor", "program": "Acquisition",
		"forests": []map[string]any{{"forest": "beta", "reach": map[string]any{"known": false, "why": "The relay is not connected."}}},
		"rows":    1, "table_sha256": crypto.SHA256Hex(table), "not_covered": []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.SignArtifact(jose.ArtifactADCSForestsEvidence, manifest)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	evidence := func(table []byte) []byte {
		raw, err := json.Marshal(map[string]string{"signed": signed, "table": base64.StdEncoding.EncodeToString(table)})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	keys := func(key *jose.SigningKey, name string) string {
		jwks, err := key.PublicJWKS()
		if err != nil {
			t.Fatal(err)
		}
		return write(name, jwks)
	}
	run := func(pkg, jwks string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := runADCSForestsVerifyEvidence([]string{"--package", pkg, "--audit-jwks", jwks, "--table-out", filepath.Join(dir, "out.csv")}, &stdout, &stderr)
		return code, stdout.String() + stderr.String()
	}
	good := write("good.json", evidence(table))
	if code, out := run(good, keys(signer, "keys.json")); code != 0 || !strings.Contains(out, "unknown when made: The relay is not connected.") {
		t.Fatalf("code %d: %s", code, out)
	}
	if code, out := run(write("changed.json", evidence(pack("forest,serial\nalpha,2b\n"))), keys(signer, "keys.json")); code == 0 || !strings.Contains(out, "was changed") {
		t.Fatalf("a changed table: %d %s", code, out)
	}
	if code, out := run(good, keys(other, "other.json")); code == 0 || !strings.Contains(out, "does not verify") {
		t.Fatalf("an unknown key: %d %s", code, out)
	}
}

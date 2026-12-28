// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/jose"
)

// verify-record checks a saved run record offline against a JWK set that the
// operator pinned, and refuses one signed by other keys or for another purpose.
func TestVerifyOrderedRolloutRecordOffline(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, body []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key, err := jose.GenerateRSASigningKey("audit-export")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := key.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"kind":"ordered_rollout_record","tenant_id":"tenant","run":{"id":"run-7","step":"done","old_fingerprint":"aa","new_fingerprint":"bb"}}`)
	saved := func(name, kind string) string {
		t.Helper()
		signature, err := key.SignArtifact(kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(map[string]any{"record": json.RawMessage(payload), "signature": signature})
		if err != nil {
			t.Fatal(err)
		}
		return write(name, body)
	}
	keys, good := write("audit-jwks.json", jwks), saved("record.json", jose.ArtifactOrderedRolloutRecord)
	var stdout, stderr bytes.Buffer
	if code := runOrderedRolloutRecordVerify([]string{"--record", good, "--audit-jwks", keys}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "verified: run run-7 of tenant tenant, step done") {
		t.Fatalf("genuine record: code %d stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	other, err := jose.GenerateRSASigningKey("audit-export")
	if err != nil {
		t.Fatal(err)
	}
	otherJWKS, err := other.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"other keys":      {"--record", good, "--audit-jwks", write("other.json", otherJWKS)},
		"another purpose": {"--record", saved("anchor.json", jose.ArtifactAuditAnchorLog), "--audit-jwks", keys},
		"no signature":    {"--record", write("bare.json", payload), "--audit-jwks", keys},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := runOrderedRolloutRecordVerify(args, &stdout, &stderr); code != 1 || strings.Contains(stdout.String(), "verified") {
			t.Errorf("%s: code %d stdout %q stderr %q", name, code, stdout.String(), stderr.String())
		}
	}
}

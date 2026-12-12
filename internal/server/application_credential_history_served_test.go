// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/store"
)

// Verify a replacement and rollback using separately signed credential
// reports. Inventory still names the active replacement after rollback.
func checkServedApplicationAssurance(t *testing.T, h *servedHarness, tok string, pinned []byte, replacement, restored signedListenerCapture, next, old store.Certificate) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	write := func(name string, raw []byte) string {
		t.Helper()
		if err := root.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(dir, name)
	}
	record := func(name string, cert store.Certificate) string {
		t.Helper()
		code, raw := secretsReq(t, h, http.MethodGet, "/api/v1/certificates/"+cert.ID+"/assurance-record", tok, nil)
		if code != http.StatusOK {
			t.Fatalf("read %s assurance: HTTP %d", name, code)
		}
		return write(name, raw)
	}
	newFile := record("replacement.json", next)
	oldFile := record("predecessor.json", old)
	base := []string{"cbom", "verify-application", "--audit-jwks", write("pinned.json", pinned), "--catalog", write("approved.json", restored.catalog), "--require-assurance"}
	archive := filepath.Join(dir, "recovery.zip")
	args := []string{"--before-export", write("first.json", replacement.report), "--previous-catalog", write("original.json", replacement.catalog), "--export", write("last.json", restored.report), "--assurance-file", newFile}
	run := func(want int, extra ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := cli.Run(t.Context(), append(base, extra...), cli.Env{}, bytes.NewReader(nil), &stdout, &stderr)
		if code != want {
			t.Fatalf("application evidence with certificate records returned %d, expected %d: %s", code, want, stderr.String())
		}
		if code == 1 {
			if stdout.Len() > 0 {
				t.Fatal("unconfirmed evidence returned a verdict")
			}
			return
		}
		type link struct {
			ID          string `json:"certificate_id"`
			Direction   string `json:"direction"`
			Fingerprint string `json:"fingerprint"`
			Digest      string `json:"record_sha256"`
		}
		type summary struct {
			Records []link   `json:"certificate_records"`
			Before  *summary `json:"before"`
		}
		var result summary
		if json.Unmarshal(stdout.Bytes(), &result) != nil || result.Before == nil || len(result.Records) != 1 || len(result.Before.Records) != 1 {
			t.Fatal("one of the two certificate records was missing")
		}
		b, a := result.Before.Records[0], result.Records[0]
		if b.ID != next.ID || b.Fingerprint != next.Fingerprint || b.Direction != "replace" || a.ID != old.ID || a.Fingerprint != old.Fingerprint || a.Direction != "rollback" || b.Digest == "" || a.Digest == "" || a.Digest == b.Digest {
			t.Fatal("the two captures did not identify the replacement and predecessor independently")
		}
	}
	run(1, args...)
	run(0, append(args, "--assurance-file", oldFile, "--bundle-out", archive)...)
	run(0, "--bundle", archive)
	t.Log("required both signed certificate records, matched the replacement and the restored predecessor, and verified the archive independently")
}

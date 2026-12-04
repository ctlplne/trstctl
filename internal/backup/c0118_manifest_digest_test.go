// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// C0118: the digest that names a restore is taken from the bytes that were
// authenticated, so a manifest swapped afterwards cannot lend its digest.
func TestC0118ManifestDigestComesFromTheAuthenticatedRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), FullManifestName)
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := WriteAuthenticatedFullManifest(path, FullManifest{Format: fullFormatTag, Version: fullVersion}, key); err != nil {
		t.Fatal(err)
	}
	onDisk, err := os.ReadFile(path) // #nosec G304 -- test reads its own tempdir path (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := ReadAuthenticatedFullManifestDigestContext(context.Background(), path, key)
	if err != nil {
		t.Fatal(err)
	}
	if digest != crypto.SHA256Hex(onDisk) {
		t.Fatalf("digest = %s, want the SHA-256 of the authenticated bytes", digest)
	}
	// A manifest that does not authenticate yields no digest at all.
	if err := os.WriteFile(path, []byte(`{"format":"trstctl-full-backup","version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, digest, err := ReadAuthenticatedFullManifestDigestContext(context.Background(), path, key); err == nil || digest != "" {
		t.Fatalf("unauthenticated manifest: err = %v digest = %q, want a refusal and no digest", err, digest)
	}
}

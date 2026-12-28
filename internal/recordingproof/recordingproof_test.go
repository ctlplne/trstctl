// SPDX-License-Identifier: BUSL-1.1

package recordingproof_test

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/recordingproof"
)

// A saved recording passes as it was written, and not when it begins with a forged copy of a
// field whose true copy follows.
func TestAForgedCopyBeforeTheTrueFieldIsRefused(t *testing.T) {
	key, err := jose.GenerateRSASigningKey("audit-export")
	if err != nil {
		t.Fatal(err)
	}
	frame := `[0.5,"o","uptime"]`
	sum := crypto.SHA256Sum([]byte(frame + "\n"))
	chain, err := recordingproof.Chain("", sum)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(recordingproof.Manifest{
		Kind: "ssh", TenantID: "t", SessionID: "s-1", FinalReceived: true, ChainHead: chain,
		SealedAt: time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC),
		Chunks:   []recordingproof.Chunk{{SHA256: hex.EncodeToString(sum), Size: len(frame) + 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := key.SignArtifact(jose.ArtifactPAMRecordingManifest, manifest)
	if err != nil {
		t.Fatal(err)
	}
	saved := `"session_id":"s-1","manifest":` + string(manifest) + `,"manifest_signature":"` + signature + `","frames":[` + frame + `]}`
	if _, err := recordingproof.Verify([]byte(`{`+saved), key.JWKS()); err != nil {
		t.Fatalf("a genuine recording: %v", err)
	}
	for _, forged := range []string{
		`"session_id":"s-2",`, `"Session_ID":"s-2",`, `"frames":[[0.5,"o","rm -rf /"]],`, `"manifest":{"tenant_id":"other"},`,
	} {
		if _, err := recordingproof.Verify([]byte(`{`+forged+saved), key.JWKS()); err == nil {
			t.Errorf("a recording that begins with %s is called genuine", forged)
		}
	}
}

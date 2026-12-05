// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/signing"
)

// A body too large for one message is signed in frames, under the same kind
// admission as a small one, and the result verifies as an ordinary signature.
func TestLargeArtifactIsSignedInFramesUnderTheSameAdmission(t *testing.T) {
	dir, err := os.MkdirTemp("", "c0305-")
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "signer.sock")
	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		_ = signing.ServeServerWithOptions(ctx, socket, signing.NewServer(), devServeOptions())
	}()
	t.Cleanup(func() { cancel(); <-serverDone; _ = os.RemoveAll(dir) })
	client := waitReady(t, socket)
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.GenerateConstrainedKeyHandle(ctx, crypto.RSA2048, "audit-export",
		[]signing.KeyPurpose{signing.PurposeAuditEvidence}, signing.PurposeAuditEvidence); err != nil {
		t.Fatal(err)
	}
	remote, err := client.SignerForHandleWithPurpose(ctx, "audit-export", signing.PurposeAuditEvidence)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jose.NewDigestSigningKey("audit-export", remote)
	if err != nil {
		t.Fatal(err)
	}
	request := func(kind string, size int) signing.ArtifactSignRequest {
		body := append([]byte(`{"pad":"`), bytes.Repeat([]byte("a"), size)...)
		return signing.ArtifactSignRequest{
			Kind: kind, TenantID: "deployment", AuthorityID: "audit-evidence", KeyID: "audit-export",
			Payload: append(body, `"}`...),
		}
	}

	large := request(jose.ArtifactAuditRetention, 1200<<10)
	result, err := client.SignArtifact(ctx, large)
	if err != nil {
		t.Fatalf("a 1.2 MiB audit segment was refused: %v", err)
	}
	payload, err := key.JWKS().VerifyArtifact(string(result.Signature), jose.ArtifactAuditRetention)
	if err != nil {
		t.Fatalf("the streamed signature does not verify: %v", err)
	}
	if !bytes.Equal(payload, large.Payload) {
		t.Fatal("the verified body is not the body that was sent")
	}
	if _, err := key.JWKS().VerifyArtifact(string(result.Signature), jose.ArtifactAuditExport); err == nil {
		t.Fatal("the streamed signature verified under another artifact kind")
	}

	if _, err := client.SignArtifact(ctx, request("trstctl.audit-evidence/forged/v1", 700<<10)); err == nil {
		t.Fatal("a large body got a forbidden artifact kind signed")
	}
	if _, err := client.SignArtifact(ctx, request(jose.ArtifactAuditRetention, signing.ArtifactStreamMaxBytes)); err == nil {
		t.Fatal("a body over the streamed limit was signed")
	}
}

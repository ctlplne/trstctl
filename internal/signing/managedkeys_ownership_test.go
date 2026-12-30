// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// A provider can answer for a different same-algorithm key after a
// configuration change. Do not return or journal that signature as a success.
func TestManagedKeySignChecksOwnershipBeforeCompletingJournal(t *testing.T) {
	provider := newJournalProvider()
	t.Cleanup(provider.cleanup)
	authorizer := managedKeyTestAuthorizer(t)
	journal := t.TempDir()
	newServer := func() *signing.Server {
		return signing.NewServer(signing.WithAuthorizer(authorizer), signing.WithManagedKeyProviders(journal, map[string]crypto.RemoteKeyLifecycle{"aws-kms": provider}))
	}
	server := newServer()
	ctx := context.Background()
	created, err := server.ManageKey(ctx, &signerpb.ManageKeyRequest{
		TenantId: "tenant-a", Provider: "aws-kms", OperationId: "create-bound",
		Action:    signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE,
		Algorithm: signerpb.Algorithm_ALGORITHM_RSA_2048,
	})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := crypto.Digest(crypto.SHA256, []byte("sign with the owned key"))
	if err != nil {
		t.Fatal(err)
	}
	request := func(nonce byte) *signerpb.SignManagedKeyRequest {
		cmd := managedKeyAuthorizedSignRequest(t, authorizer, created.GetKeyId(), digest, nonce, time.Now().Add(time.Minute), signing.PurposeCASign)
		cmd.OperationId = "sign-bound"
		return cmd
	}
	wrong, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Destroy()
	original := provider.keys[created.GetKeyId()]
	provider.keys[created.GetKeyId()] = wrong
	reply, err := server.SignManagedKey(ctx, request(1))
	provider.keys[created.GetKeyId()] = original
	if status.Code(err) != codes.Unavailable || len(reply.GetSignature()) != 0 {
		t.Errorf("wrong key returned status %v and %d signature bytes", status.Code(err), len(reply.GetSignature()))
	}
	server = newServer()
	recovered, err := server.SignManagedKey(ctx, request(2))
	if err != nil || recovered.GetReplayed() || provider.sign != 2 {
		t.Errorf("restored provider re-signed=%v, replayed=%v, err=%v", provider.sign == 2, recovered.GetReplayed(), err)
	}
	if err := crypto.VerifyDigest(original.Public(), digest, recovered.GetSignature(), crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal("recovered signature failed verification under owned key")
	}
	replayed, err := server.SignManagedKey(ctx, request(3))
	if err != nil || !replayed.GetReplayed() || provider.sign != 2 || !bytes.Equal(replayed.GetSignature(), recovered.GetSignature()) {
		t.Error("verified signature was not replayed exactly")
	}

	// Simulate upgrading a signer that had completed the operation with
	// the wrong public key. No fresh provider operation is safe on replay.
	path := filepath.Join(journal, "managed-key-operations", "sign-"+crypto.SHA256Hex([]byte("sign-bound"))+".json")
	body, err := os.ReadFile(path) // #nosec G304 -- test reads the exact journal file beneath its own TempDir (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(body, &record); err != nil {
		t.Fatal(err)
	}
	record["signature"], err = wrong.SignDigest(digest, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	body, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	stale, err := newServer().SignManagedKey(ctx, request(4))
	if status.Code(err) != codes.DataLoss || len(stale.GetSignature()) != 0 || provider.sign != 2 {
		t.Error("an invalid completed record returned a signature or contacted the provider")
	}
}

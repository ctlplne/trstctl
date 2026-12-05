// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/kek"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// C0532: a caller of the Sign RPC cannot make the signer's delegation receipt
// key sign a digest it chose, so it cannot mint a receipt that carries the
// signer's own key. Only the signing ApplyDelegation does for its own receipt
// goes through.
func TestC0532ReceiptKeySignsOnlyInsideApplyDelegation(t *testing.T) {
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	s, err := NewPersistentServer(NewKeyStore(filepath.Join(dir, "keys"), wrapper))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown()
	if _, err := s.generateDelegationReceiptKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	request := &signerpb.SignRequest{
		Handle: &signerpb.KeyHandle{Id: delegationReceiptHandle},
		Digest: crypto.SHA256Sum([]byte("a receipt body the caller wrote")), Hash: signerpb.Hash_HASH_SHA256,
		Purpose: signerpb.KeyPurpose_KEY_PURPOSE_AUDIT_EVIDENCE, OperationId: "pcas-delegation-receipt:tenant-a:op-1",
	}
	if _, err := s.Sign(context.Background(), request); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("generic Sign with the receipt key = %v, want FailedPrecondition", err)
	}
	if _, err := s.Sign(context.WithValue(context.Background(), delegationReceiptSigning{}, true), request); err != nil {
		t.Fatalf("the signer's own receipt signing was refused: %v", err)
	}
}

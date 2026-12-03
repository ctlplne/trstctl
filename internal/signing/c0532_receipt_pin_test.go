// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"encoding/json"
	"testing"

	"google.golang.org/grpc"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/succession/delegation"
)

type receiptPinFake struct {
	signerpb.SignerServiceClient
	receipt []byte
	public  []byte
}

func (f receiptPinFake) ApplyDelegation(context.Context, *signerpb.ApplyDelegationRequest, ...grpc.CallOption) (*signerpb.ApplyDelegationResponse, error) {
	return &signerpb.ApplyDelegationResponse{SignedReceiptJson: f.receipt}, nil
}

func (f receiptPinFake) GetPublicKey(context.Context, *signerpb.GetPublicKeyRequest, ...grpc.CallOption) (*signerpb.GetPublicKeyResponse, error) {
	return &signerpb.GetPublicKeyResponse{PublicKey: f.public}, nil
}

// C0532: a receipt signed by a key pair the receipt itself carries verifies by
// itself, so the client must also require the signer's own receipt key.
func TestC0532DelegationReceiptMustCarryTheSignersKey(t *testing.T) {
	command := delegation.Command{TenantID: "tenant-a", OperationID: "op-1", Kind: "set", ScopeID: "scope-a", EpochFloor: 3}
	forgedKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer forgedKey.Destroy()
	receipt := delegation.Receipt{Command: command, AppliedFloor: 3, PublicKeyDER: forgedKey.Public().DER}
	body, err := receipt.SignedBody()
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Signature, err = crypto.SignMessage(forgedKey, body); err != nil {
		t.Fatal(err)
	}
	if err := receipt.Verify(); err != nil {
		t.Fatalf("the forged receipt must verify by itself, which is the gap: %v", err)
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	genuine, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer genuine.Destroy()
	client := &Client{svc: receiptPinFake{receipt: data, public: genuine.Public().DER}}
	if _, err := client.ApplyDelegation(context.Background(), command); err == nil {
		t.Fatal("a receipt signed by a key other than the signer's receipt key was accepted")
	}
	client = &Client{svc: receiptPinFake{receipt: data, public: forgedKey.Public().DER}}
	if _, err := client.ApplyDelegation(context.Background(), command); err != nil {
		t.Fatalf("a receipt under the signer's own receipt key was refused: %v", err)
	}
}

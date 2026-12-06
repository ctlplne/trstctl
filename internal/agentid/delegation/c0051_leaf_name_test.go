// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"bytes"
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

// TestC0051SignerNamesTheLeafAfterTheChainHead proves the signer-side half of
// C0051: a chain-bound credential is named after the verified head record's
// delegate, whatever trust anchor reference the caller asserted, while a
// request with no chain keeps its asserted subject handle.
func TestC0051SignerNamesTheLeafAfterTheChainHead(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	chain, _ := criticalValidityChain(t, Window{NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(20 * time.Minute).Unix()})
	head := chain[len(chain)-1].Record.DelegateID
	if head == "" {
		t.Fatal("the fixture chain has no head delegate")
	}
	const asserted = "someone-else-entirely"
	if got := issuanceSubjectCN(signing.IssuancePreconditions{TrustAnchorRef: asserted}, chain); got != head {
		t.Fatalf("chain-bound leaf name = %q, want the head delegate %q", got, head)
	}
	if got := issuanceSubjectCN(signing.IssuancePreconditions{TrustAnchorRef: asserted}, nil); got != asserted {
		t.Fatalf("leaf name with no chain = %q, want the asserted handle", got)
	}
	if got := issuanceSubjectCN(signing.IssuancePreconditions{}, nil); got != "agid-agent" {
		t.Fatalf("default leaf name = %q", got)
	}

	// And in the minted certificate itself.
	pre, err := encodePreconditionsForTest(PreconditionsBody{Chain: chain})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewBindingMaterial([]byte("chain-head-digest"), nil, "", nil, "fido2:root", nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := binding.Encode()
	if err != nil {
		t.Fatal(err)
	}
	op := NewIssuanceKeyOp(IssuanceKeyOpConfig{})
	_ = signing.NewServer(signing.WithIssuanceKeyOp(op)) // inject real signer custody
	issued, err := op.MintApprovedCredential(context.Background(), signing.IssuancePreconditions{
		TenantID: "t1", TrustAnchorRef: asserted, Preconditions: pre,
	}, signing.IssuanceDecision{Approved: true, BindingMaterial: encoded}, crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(issued.EncodedRecord, []byte(asserted)) {
		t.Fatal("the certificate carries the caller's asserted name")
	}
	if !bytes.Contains(issued.EncodedRecord, []byte(head)) {
		t.Fatalf("the certificate does not name the head delegate %q", head)
	}
}

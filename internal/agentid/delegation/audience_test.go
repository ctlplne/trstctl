// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

// The signer makes no key for a chain in which a hop leaves out the audience that its parent
// names, although every other resource may be left out.
func TestTheSignerRefusesAHopWithoutTheAudienceOfItsParent(t *testing.T) {
	with := func(a Authority, resources ...ResourceSelector) Authority { a.Resources = resources; return a }
	path := ResourceSelector{Kind: "path", Value: "/data"}
	named := ResourceSelector{Kind: " Audience ", Value: "tool-server"}
	rootSigner, rootDER := signerWithDER(t)
	midSigner, midDER := signerWithDER(t)
	bc := buildChain(t, nil, "t1", []hop{
		{delegatorID: "root", delegatorKeyID: "root-key", delegateID: "mid", authority: with(wideAuthority(), path, named), depthRemaining: 3, validity: openWindow()},
		{delegatorID: "mid", delegatorKeyID: "mid-key", delegateID: "leaf", authority: with(narrowerAuthority(), path), depthRemaining: 2, validity: openWindow()},
	}, []crypto.Signer{rootSigner, midSigner}, [][]byte{rootDER, midDER})
	f := newGateFixture(t, map[string]RootAnchor{"root-key": {PublicDER: rootDER, AuthRef: "fido2:x"}}, nil, nil, nil)
	pre, _ := encodePreconditionsForTest(PreconditionsBody{Chain: bc.envelopes})
	res := runGatedIssue(t, f.log, f.gate, signing.IssuancePreconditions{TenantID: "t1", TrustAnchorRef: "leaf", Preconditions: pre}, f.mintKeyOp(t))
	if res.decision.Approved || f.keystore.keyOps() != 0 {
		t.Fatalf("a hop without the audience was approved=%t with %d key operations", res.decision.Approved, f.keystore.keyOps())
	}
	art := decodeRefusalForTest(t, res.decision.RefusalRecord)
	if art.FailedCheck != CheckNarrowing || !strings.Contains(art.Detail, "audience") {
		t.Fatalf("refusal = %q %q", art.FailedCheck, art.Detail)
	}
}

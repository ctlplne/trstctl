// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// C0374: the chain an operator configures for a code-signing key is held to the
// same structure as one attached over the API. A leaf followed by a CA that did
// not sign it is refused when the configuration loads.
func TestConfiguredCodeSigningChainMustLinkC0374(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "release signer", RequestedEKUs: []string{"codeSigning"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, other := newP9CA(t), newP9CA(t)
	leaf := crypto.EncodeCertificatePEM(issuer.issue(t, csrDER, "codeSigning"))

	linked := append(append([]byte{}, leaf...), crypto.EncodeCertificatePEM(issuer.rootDER)...)
	if chain, err := loadCodeSigningKeyChain(linked, key); err != nil || len(chain) != 2 {
		t.Fatalf("a linked chain: %d certificates, %v", len(chain), err)
	}
	unlinked := append(append([]byte{}, leaf...), crypto.EncodeCertificatePEM(other.rootDER)...)
	if _, err := loadCodeSigningKeyChain(unlinked, key); err == nil || !strings.Contains(err.Error(), "not signed by") {
		t.Fatalf("a chain whose CA did not sign the leaf was accepted: %v", err)
	}
}
